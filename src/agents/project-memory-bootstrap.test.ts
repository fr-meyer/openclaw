import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { onTrustedInternalDiagnosticEvent } from "../infra/diagnostic-events.js";
import * as diagnosticsTimeline from "../infra/diagnostics-timeline.js";
import type { MemorySearchResult } from "../memory-host-sdk/host/types.js";
import {
  bindMemoryProvider,
  withMemoryCandidateAdmission,
} from "../plugins/memory-provider-adapter.js";
import { settleMemoryProviderOpen } from "../plugins/memory-provider-open.js";
import type {
  MemoryProviderHandle,
  MemorySearchHit,
} from "../plugins/memory-provider-runtime-types.js";
import type { MemoryCallerContext } from "../plugins/memory-provider-types.js";
import { ProjectMemoryBudget } from "../plugins/project-memory-budget.js";
import {
  admittedWorkspaceMemoryPath,
  filterProjectScopedCuratedContextFiles,
  prepareProjectMemoryBootstrap,
} from "./project-memory-bootstrap.js";

const runtimeMocks = vi.hoisted(() => ({
  getManager: vi.fn(),
  getProvider: vi.fn(),
  listCurated: vi.fn(),
  search: vi.fn(),
  legacyRuntime: undefined as unknown,
  providerRuntime: undefined as unknown,
}));

// These fast-provider cases exclude cold module loading from their latency fixture.
beforeAll(async () => {
  await import("../plugins/memory-audience.js");
});

const projectKeys = ["github.com/OpenClaw/OpenClaw"];
const bootstrap = (overrides: Partial<Parameters<typeof prepareProjectMemoryBootstrap>[0]> = {}) =>
  prepareProjectMemoryBootstrap({
    cfg: {},
    agentId: "main",
    activeProjectKeys: projectKeys,
    ...overrides,
  });

function expectProjectSelection(lines: string[]) {
  const rendered = lines.join("\n");
  expect(rendered).toContain("Use the release helper.");
  expect(rendered).not.toMatch(
    /Foreign fact|Untrusted project instruction|Missing-provenance project instruction|<!--/,
  );
  expect(rendered.length).toBeLessThanOrEqual(2_000);
}

const logMocks = vi.hoisted(() => ({ debug: vi.fn(), warn: vi.fn() }));

vi.mock("../plugins/memory-state.js", () => ({
  getMemoryRuntime: () => runtimeMocks.legacyRuntime,
  resolveLoadedMemoryProviderKind: () =>
    runtimeMocks.providerRuntime ? "native" : runtimeMocks.legacyRuntime ? "legacy" : undefined,
}));
vi.mock("../plugins/memory-runtime.js", () => ({
  getActiveMemoryProviderCore: (...args: unknown[]) => runtimeMocks.getProvider(...args),
}));
vi.mock("../logging/subsystem.js", () => ({ createSubsystemLogger: () => logMocks }));

const entry = {
  path: "MEMORY.md",
  startLine: 2,
  endLine: 2,
  score: 0.8,
  snippet:
    "Use the release helper. <!-- trigger: release helper --> <!-- importance: 8 --> <!-- project: github.com/OpenClaw/OpenClaw -->",
  source: "memory",
  projectKey: projectKeys[0],
  importance: 8,
  provenance: { originClass: "owner", sessionKind: "interactive", observedAt: 1 },
} satisfies MemorySearchResult;
const entries = [
  entry,
  {
    ...entry,
    startLine: 3,
    endLine: 3,
    score: 0.9,
    snippet: "Foreign fact.",
    projectKey: "github.com/example/other",
    importance: 10,
  },
];

const hit = (
  id: string,
  excerpt: string,
  keys = projectKeys,
  importance?: number,
): MemorySearchHit => ({
  reference: { providerId: "records", id },
  excerpt,
  automaticRecall: { eligible: true, projectKeys: keys, importance },
});
const nativeEntries = [
  hit("release", "Use the release helper.", projectKeys, 8),
  hit("foreign", "Foreign fact.", ["github.com/example/other"], 10),
];

async function prepareLegacy(
  candidates: MemorySearchResult[],
  activeProjectKeys: string[] = projectKeys,
): Promise<string[]> {
  runtimeMocks.listCurated.mockResolvedValue(candidates);
  runtimeMocks.getManager.mockResolvedValue({
    manager: { listCuratedProjectCandidates: runtimeMocks.listCurated },
  });
  return bootstrap({ activeProjectKeys });
}

function setProvider(
  overrides: Partial<Omit<MemoryProviderHandle, "capabilities">> & {
    capabilities?: Pick<MemoryProviderHandle["capabilities"], "candidates"> &
      Partial<Pick<MemoryProviderHandle["capabilities"], "projectFilter">>;
  } = {},
) {
  const provider = {
    capabilities: { candidates: ["project"] },
    candidates: runtimeMocks.listCurated,
    close: vi.fn(),
    ...overrides,
  };
  runtimeMocks.getProvider.mockResolvedValue({ provider });
  return provider;
}

async function prepareNative(
  candidates: MemorySearchHit[],
  activeProjectKeys: string[] = projectKeys,
): Promise<string[]> {
  runtimeMocks.listCurated.mockResolvedValue({ hits: candidates });
  setProvider();
  return bootstrap({ activeProjectKeys });
}

function resetRuntime(native: boolean) {
  vi.resetAllMocks();
  runtimeMocks.legacyRuntime = native
    ? undefined
    : { getMemorySearchManager: runtimeMocks.getManager };
  runtimeMocks.providerRuntime = native ? { open: vi.fn() } : undefined;
}

it.each(["legacy", "native"])("filters project recall and its budget via %s", async (runtime) => {
  resetRuntime(runtime === "native");
  const rejected = ["Untrusted project instruction.", "Missing-provenance project instruction."];
  const lines =
    runtime === "legacy"
      ? await prepareLegacy([
          ...entries,
          ...rejected.map((snippet, index) => ({
            ...entry,
            startLine: index + 4,
            snippet,
            provenance:
              index === 0 ? { ...entry.provenance, originClass: "untrusted" as const } : undefined,
          })),
        ])
      : await prepareNative([
          ...nativeEntries,
          ...rejected.map((excerpt, index) =>
            Object.assign({}, nativeEntries[0]!, {
              excerpt,
              automaticRecall: index === 0 ? { eligible: false, projectKeys } : undefined,
            }),
          ),
        ]);
  expectProjectSelection(lines);
});

it("uses only the admitted agent note, including when its prompt text was clipped", () => {
  const note = {
    name: "MEMORY.md" as const,
    path: "/agent/MEMORY.md",
    content: "Agent fact",
    missing: false,
  };
  const other = { ...note, path: "/work/MEMORY.md", content: "Different fact" };
  const clipped = [{ path: note.path, content: "Age…" }];
  expect(admittedWorkspaceMemoryPath("/agent", [other, note], clipped)).toBe(note.path);
  expect(admittedWorkspaceMemoryPath("/agent", [other, note], [other])).toBeUndefined();
  const scoped = { ...note, content: "Fact <!-- project: github.com/example/private -->" };
  expect(admittedWorkspaceMemoryPath("/agent", [scoped], clipped)).toBeUndefined();
});

describe("project memory bootstrap", () => {
  beforeEach(() => resetRuntime(false));

  it("includes entries from every project retained in the session active set", async () => {
    const rendered = (
      await prepareLegacy(entries, ["github.com/example/other", "github.com/OpenClaw/OpenClaw"])
    ).join("\n");
    expect(rendered).toContain("Use the release helper.");
    expect(rendered).toContain("Foreign fact.");
  });

  it("never emits a partial entry or exceeds the hard budget", async () => {
    const crowded = Array.from({ length: 10 }, (_, index) => ({
      ...entries[0]!,
      startLine: index + 1,
      snippet: `${String(index)} ${"bounded entry ".repeat(50)}`,
    }));
    const lines = await prepareLegacy(crowded);
    expect(lines.join("\n").length).toBeLessThanOrEqual(2_000);
    expect(lines.slice(2, -1).every((line) => /\(Source: MEMORY\.md#L\d+\)$/u.test(line))).toBe(
      true,
    );
  });

  it("truncates long entries before admission while preserving the hard cap", async () => {
    const rendered = (await prepareLegacy([{ ...entry, snippet: "🧠".repeat(1_000) }])).join("\n");
    expect(rendered).toContain("…");
    expect(rendered.length).toBeLessThanOrEqual(2_000);
  });

  it("admits a later exact-fit entry after skipping an oversized entry", async () => {
    const first = Array.from({ length: 3 }, (_, index) => ({
      ...entries[0]!,
      startLine: index + 1,
      snippet: "a".repeat(550),
    }));
    const prefix = await prepareLegacy(first);
    const sourceSuffix = " (Source: MEMORY.md#L5)";
    const remaining = 2_000 - prefix.join("\n").length;
    const lastSnippet = "z".repeat(remaining - "- ".length - sourceSuffix.length - 1);
    const lines = await prepareLegacy([
      ...first,
      { ...entries[0]!, startLine: 4, snippet: "b".repeat(600) },
      { ...entries[0]!, startLine: 5, snippet: lastSnippet },
      { ...entries[0]!, startLine: 6, snippet: "Does not fit." },
    ]);

    expect(lines).toEqual([...prefix.slice(0, -1), `- ${lastSnippet}${sourceSuffix}`, ""]);
    expect(lines.join("\n")).toHaveLength(2_000);
  });

  it("keeps sessions without an active repository unchanged", async () => {
    await expect(prepareLegacy(entries, [])).resolves.toEqual([]);
    expect(runtimeMocks.getManager).not.toHaveBeenCalled();
  });

  it("filters tagged raw entries fail-closed with the all-keys rule", () => {
    const facts = [
      "- Global fact.",
      "- Alpha fact. <!-- project: github.com/acme/Alpha -->",
      "- Shared fact. <!-- project: github.com/acme/Alpha; github.com/acme/Beta -->",
      "- Invalid fact. <!-- project: github.com/acme/Beta< -->",
      "- Mixed invalid fact. <!-- project: github.com/acme/Alpha; bad< -->",
      "- Unterminated fact. <!-- project: github.com/acme/Alpha",
    ];
    const contextFiles = [{ path: "MEMORY.md", content: facts.join("\n") }];
    for (const count of [0, 1, 2]) {
      const activeProjectKeys = count
        ? ["github.com/acme/Alpha", "github.com/acme/Beta"].slice(0, count)
        : undefined;
      expect(filterProjectScopedCuratedContextFiles({ contextFiles, activeProjectKeys })).toEqual([
        { path: "MEMORY.md", content: facts.slice(0, count + 1).join("\n") },
      ]);
    }
  });

  it("leaves context files with missing or blank paths for the prompt renderer to ignore", () => {
    const contextFiles = [
      { path: undefined as unknown as string, content: "Missing path" },
      { path: "   ", content: "Blank path" },
    ];

    expect(filterProjectScopedCuratedContextFiles({ contextFiles })).toEqual(contextFiles);
  });

  it("uses the dedicated curated listing instead of a daily-note-crowded search", async () => {
    runtimeMocks.search.mockResolvedValue(
      Array.from({ length: 100 }, (_, index) => ({
        ...entries[0]!,
        path: `memory/2026-07-${String(index + 1).padStart(2, "0")}.md`,
      })),
    );
    runtimeMocks.listCurated.mockResolvedValue([entries[0]]);
    runtimeMocks.getManager.mockResolvedValue({
      manager: {
        search: runtimeMocks.search,
        listCuratedProjectCandidates: runtimeMocks.listCurated,
      },
    });

    const rendered = (
      await prepareProjectMemoryBootstrap({
        cfg: {},
        agentId: "main",
        activeProjectKeys: ["github.com/OpenClaw/OpenClaw"],
      })
    ).join("\n");
    expect(rendered).toContain("Use the release helper.");
    expect(runtimeMocks.search).not.toHaveBeenCalled();
    expect(runtimeMocks.listCurated).toHaveBeenCalledWith({
      activeProjectKeys: ["github.com/OpenClaw/OpenClaw"],
      limit: 48,
    });
  });

  it("cites legacy chunks by start line from the already-loaded runtime", async () => {
    const lines = await prepareLegacy([
      { ...entries[0]!, startLine: 5, endLine: 6, source: undefined as never },
    ]);

    expect(runtimeMocks.getManager).toHaveBeenCalledWith({
      cfg: {},
      agentId: "main",
      purpose: "default",
    });
    expect(runtimeMocks.getProvider).not.toHaveBeenCalled();
    expect(lines).toContain("- Use the release helper. (Source: MEMORY.md#L5)");
  });

  it("omits entries the prompt already carries through an injected MEMORY.md", async () => {
    const second = {
      ...entry,
      startLine: 3,
      endLine: 3,
      snippet: "Run the second check. <!-- project: github.com/OpenClaw/OpenClaw -->",
    };
    runtimeMocks.listCurated.mockResolvedValue([entry, second]);
    runtimeMocks.getManager.mockResolvedValue({
      manager: { listCuratedProjectCandidates: runtimeMocks.listCurated },
    });
    const memory = `# Memory\n- ${entry.snippet}\n- ${second.snippet}\n`;
    // A private session injects the whole file; the budget can also cut one entry from it.
    await expect(
      bootstrap({ contextFiles: [{ path: "/w/MEMORY.md", content: memory }] }),
    ).resolves.toEqual([]);
    const truncated = (
      await bootstrap({ contextFiles: [{ path: "/w/MEMORY.md", content: `- ${entry.snippet}` }] })
    ).join("\n");
    expect(truncated).toContain("Run the second check. (Source: MEMORY.md#L3)");
    expect(truncated).not.toContain("Use the release helper.");
    // The prompt renderer drops a foreign-project entry with the same text; recall keeps its copy.
    const foreign = (
      await bootstrap({
        contextFiles: [
          {
            path: "/w/MEMORY.md",
            content: `- Run the second check. <!-- project: github.com/example/other -->`,
          },
        ],
      })
    ).join("\n");
    expect(foreign).toContain("Run the second check. (Source: MEMORY.md#L3)");
    // Subagent, cron, group and channel sessions omit root memory and keep the recall.
    const shared = (
      await bootstrap({ contextFiles: [{ path: "/w/AGENTS.md", content: "Agents" }] })
    ).join("\n");
    expect(shared).toContain("Use the release helper. (Source: MEMORY.md#L2)");
    expect(shared).toContain("Run the second check. (Source: MEMORY.md#L3)");
  });

  it("does not load the slot plugin when no memory runtime is active", async () => {
    runtimeMocks.legacyRuntime = undefined;

    await expect(prepareLegacy([entries[0]!])).resolves.toEqual([]);
    expect(runtimeMocks.getManager).not.toHaveBeenCalled();
    expect(runtimeMocks.getProvider).not.toHaveBeenCalled();
  });
});

describe("native project memory bootstrap", () => {
  beforeEach(() => resetRuntime(true));

  it("includes entries from every project retained in the session active set", async () => {
    const rendered = (
      await prepareNative(nativeEntries, [
        "github.com/example/other",
        "github.com/OpenClaw/OpenClaw",
      ])
    ).join("\n");
    expect(rendered).toContain("Use the release helper.");
    expect(rendered).toContain("Foreign fact.");
  });

  it("filters every project key without requesting unsupported provider filtering", async () => {
    setProvider({ capabilities: { candidates: ["trigger", "project"], projectFilter: false } });
    runtimeMocks.listCurated.mockResolvedValue({
      hits: [
        hit("release", "Use the release helper.", ["alpha", "beta"]),
        hit("foreign", "Foreign fact.", ["alpha", "inactive"]),
      ],
    });

    const rendered = (await bootstrap({ activeProjectKeys: ["alpha", "beta"] })).join("\n");

    expect(runtimeMocks.listCurated).toHaveBeenCalledExactlyOnceWith({
      kind: "project",
      limit: 48,
    });
    expect(rendered).toContain("Use the release helper.");
    expect(rendered).not.toContain("Foreign fact.");
  });

  it("uses the dedicated curated listing instead of a daily-note-crowded search", async () => {
    runtimeMocks.search.mockResolvedValue([]);
    runtimeMocks.listCurated.mockResolvedValue({ hits: [nativeEntries[0]] });
    setProvider({
      capabilities: { candidates: ["project"], projectFilter: true },
      search: runtimeMocks.search,
    });

    const rendered = (await bootstrap()).join("\n");
    expect(rendered).toContain("Use the release helper.");
    expect(runtimeMocks.search).not.toHaveBeenCalled();
    expect(runtimeMocks.listCurated).toHaveBeenCalledWith({
      kind: "project",
      activeProjectKeys: ["github.com/OpenClaw/OpenClaw"],
      limit: 48,
    });
  });

  it("skips undeclared project capability and releases its lease", async () => {
    const { close } = setProvider({ capabilities: { candidates: ["trigger"] } });
    expect(await bootstrap({ activeProjectKeys: ["alpha"] })).toEqual([]);
    expect(runtimeMocks.listCurated).not.toHaveBeenCalled();
    expect(close).toHaveBeenCalledOnce();
  });

  it("omits optional project recall when provider cleanup rejects", async () => {
    const { close } = setProvider({
      close: vi.fn().mockRejectedValue(new Error("provider cleanup failed")),
    });
    runtimeMocks.listCurated.mockResolvedValue({ hits: nativeEntries });

    await expect(bootstrap()).resolves.toEqual([]);
    expect(runtimeMocks.listCurated).toHaveBeenCalledOnce();
    expect(close).toHaveBeenCalledOnce();
    expect(logMocks.debug).toHaveBeenCalledWith(
      expect.stringContaining(
        "project memory cleanup failed for memory-core: Error: provider cleanup failed",
      ),
    );
  });

  it.each(["selection", "close"])(
    "does not inject records after caller authority is revoked during %s",
    async (during) => {
      let active = true;
      const close = vi.fn(async () => {
        if (during === "close") {
          active = false;
        }
      });
      setProvider({ close });
      runtimeMocks.listCurated.mockImplementation(async () => {
        if (during === "selection") {
          active = false;
        }
        return { hits: nativeEntries };
      });
      expect(
        await bootstrap({
          context: {
            authority: { kind: "host", operation: "project-test" },
            assertCurrent() {
              if (!active) {
                throw new Error("revoked");
              }
            },
          },
        }),
      ).toEqual([]);
      expect(close).toHaveBeenCalledOnce();
    },
  );
});

function recallCaller(
  caller: AbortController,
  assertCurrent: () => void = () => {},
): MemoryCallerContext {
  return {
    authority: { kind: "host", operation: "project-test" },
    signal: caller.signal,
    assertCurrent,
  };
}

it("keeps the original candidate admission check when the same request reenters", async () => {
  const request = { kind: "project" as const, limit: 48 };
  const read = vi.fn(async () => ({ hits: [] }));
  const nestedRead = vi.fn(async () => undefined);
  const check = vi.fn<() => void>();
  const provider = bindMemoryProvider(
    {
      capabilities: {
        sources: ["memory"],
        pagination: false,
        candidates: ["project"],
        projectFilter: false,
      },
      search: vi.fn(),
      get: vi.fn(),
      health: vi.fn(),
      candidates: read,
      close: vi.fn(async () => {}),
    },
    "records",
    recallCaller(new AbortController()),
  );
  try {
    await withMemoryCandidateAdmission(request, check, async () => {
      await expect(withMemoryCandidateAdmission(request, () => {}, nestedRead)).rejects.toThrow(
        "memory candidate request already has an admission check",
      );
      expect(nestedRead).not.toHaveBeenCalled();
      check.mockImplementationOnce(() => {
        throw new Error("Original candidate admission ended");
      });
      await expect(provider.candidates!(request)).rejects.toThrow(
        "Original candidate admission ended",
      );
      expect(read).not.toHaveBeenCalled();
    });
    await expect(
      withMemoryCandidateAdmission(request, check, () => provider.candidates!(request)),
    ).resolves.toEqual({ hits: [] });
    expect(read).toHaveBeenCalledOnce();
  } finally {
    await provider.close();
  }
});

it.each([
  "timer",
  "elapsed clock",
  "abort first at cutoff",
  "timeout first at cutoff",
  "caller retirement",
] as const)("skips legacy candidate admission after %s", async (boundary) => {
  resetRuntime(false);
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  const clock = vi.spyOn(performance, "now").mockReturnValue(0);
  const caller = new AbortController();
  const reason = new Error("Synthetic caller cancellation");
  const budget = new ProjectMemoryBudget();
  const manager = { close: vi.fn(), listCuratedProjectCandidates: runtimeMocks.listCurated };
  const lookup = Promise.withResolvers<{ manager: typeof manager }>();
  runtimeMocks.getManager.mockReturnValueOnce(lookup.promise);
  runtimeMocks.listCurated.mockResolvedValue(entries);
  let callerCurrent = true;
  try {
    await budget.run(() => {
      clock.mockReturnValue(700);
      return Promise.resolve();
    });
    if (boundary === "abort first at cutoff") {
      setTimeout(() => caller.abort(reason), 300);
    }
    let result: string[] | undefined;
    const preparation = bootstrap({
      budget,
      context: recallCaller(caller, () => {
        if (!callerCurrent) {
          throw new Error("Synthetic caller retired");
        }
      }),
    }).then((lines) => {
      result = lines;
    });
    expect(runtimeMocks.getManager).toHaveBeenCalledWith({
      cfg: {},
      agentId: "main",
      purpose: "default",
    });
    if (boundary === "timeout first at cutoff") {
      setTimeout(() => caller.abort(reason), 300);
    }
    if (boundary === "caller retirement") {
      callerCurrent = false;
    } else {
      clock.mockReturnValue(1_000);
    }
    if (boundary === "timer" || boundary.endsWith("at cutoff")) {
      await vi.advanceTimersByTimeAsync(300);
      expect(result).toEqual([]);
    }
    lookup.resolve({ manager });
    await vi.advanceTimersByTimeAsync(0);
    expect(result).toEqual([]);
    await preparation;
    expect(runtimeMocks.listCurated).not.toHaveBeenCalled();
    expect(manager.close).not.toHaveBeenCalled();
    const budgetExpired = ["timer", "elapsed clock", "timeout first at cutoff"].includes(boundary);
    expect(logMocks.warn).toHaveBeenCalledTimes(budgetExpired ? 1 : 0);
    expect(caller.signal.reason).toBe(boundary.endsWith("at cutoff") ? reason : undefined);
    expect(vi.getTimerCount()).toBe(0);
  } finally {
    lookup.resolve({ manager });
    clock.mockRestore();
    vi.useRealTimers();
  }
});

it.each(["elapsed clock", "caller retirement"] as const)(
  "lets an admitted legacy read settle without publishing after %s",
  async (boundary) => {
    resetRuntime(false);
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const clock = vi.spyOn(performance, "now").mockReturnValue(0);
    const caller = new AbortController();
    let callerCurrent = true;
    const read = Promise.withResolvers<MemorySearchResult[]>();
    const manager = { close: vi.fn(), listCuratedProjectCandidates: runtimeMocks.listCurated };
    runtimeMocks.getManager.mockResolvedValue({ manager });
    runtimeMocks.listCurated.mockReturnValueOnce(read.promise);
    try {
      let result: string[] | undefined;
      const preparation = bootstrap({
        context: recallCaller(caller, () => {
          if (!callerCurrent) {
            throw new Error("Synthetic caller retired");
          }
        }),
      }).then((lines) => {
        result = lines;
      });
      await vi.advanceTimersByTimeAsync(0);
      expect(runtimeMocks.listCurated).toHaveBeenCalledOnce();

      if (boundary === "elapsed clock") {
        clock.mockReturnValue(1_000);
      } else {
        callerCurrent = false;
      }
      read.resolve(entries);
      await vi.advanceTimersByTimeAsync(0);
      expect(result).toEqual([]);
      await preparation;
      await vi.advanceTimersByTimeAsync(1_000);
      expect(logMocks.warn).toHaveBeenCalledTimes(boundary === "elapsed clock" ? 1 : 0);
      expect(caller.signal.aborted).toBe(false);
      expect(manager.close).not.toHaveBeenCalled();
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      read.resolve(entries);
      clock.mockRestore();
      vi.useRealTimers();
    }
  },
);

it.each([
  "project-memory.legacy.candidates",
  "project-memory.legacy.manager",
  "project-memory.select",
] as const)("drops legacy recall when diagnostics consume the budget at %s", async (boundary) => {
  resetRuntime(false);
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  const clock = vi.spyOn(performance, "now").mockReturnValue(0);
  const diagnostics = vi.spyOn(diagnosticsTimeline, "observeDiagnosticsTimelinePhases");
  diagnostics.mockImplementation((scope) => ({
    mark(phase) {
      if (phase === boundary) {
        clock.mockReturnValue(1_000);
      }
    },
    [Symbol.dispose]() {
      if (scope === boundary) {
        clock.mockReturnValue(1_000);
      }
    },
  }));
  try {
    await expect(prepareLegacy(entries)).resolves.toEqual([]);
    expect(runtimeMocks.listCurated).toHaveBeenCalledTimes(
      boundary === "project-memory.legacy.candidates" ? 0 : 1,
    );
    await vi.advanceTimersByTimeAsync(1_000);
    expect(logMocks.warn).toHaveBeenCalledTimes(1);
    expect(vi.getTimerCount()).toBe(0);
  } finally {
    diagnostics.mockRestore();
    clock.mockRestore();
    vi.useRealTimers();
  }
});

it.each([
  ["legacy", "timeout"],
  ["open", "timeout"],
  ["native", "timeout"],
  ["close", "timeout"],
  ["open", "caller cancellation"],
  ["native", "caller cancellation"],
  ["close", "caller cancellation"],
  ["open", "elapsed clock"],
  ["native", "elapsed clock"],
  ["close", "elapsed clock"],
  ["candidate marker", "elapsed clock"],
  ["bound admission marker", "elapsed clock"],
  ["select disposal", "elapsed clock"],
] as const)(
  "bounds optional project recall during %s on %s",
  async (stage, stopReason) => {
    const legacy = stage === "legacy";
    resetRuntime(!legacy);
    vi.useFakeTimers();
    const elapsedClock = stopReason === "elapsed clock";
    const clock = elapsedClock ? vi.spyOn(performance, "now").mockReturnValue(0) : undefined;
    const diagnosticBoundary =
      stage === "candidate marker" || stage === "bound admission marker" || stage === "select disposal";
    const diagnostics = diagnosticBoundary
      ? vi.spyOn(diagnosticsTimeline, "observeDiagnosticsTimelinePhases")
      : undefined;
    diagnostics?.mockImplementation((scope) => ({
      mark(phase) {
        if (
          (stage === "candidate marker" && phase === "project-memory.candidates") ||
          (stage === "bound admission marker" && phase === "memory.provider-call.execute")
        ) {
          clock?.mockReturnValue(1_000);
        }
      },
      [Symbol.dispose]() {
        if (stage === "select disposal" && scope === "project-memory.select") {
          clock?.mockReturnValue(1_000);
        }
      },
    }));
    const pending = Promise.withResolvers<void>();
    const entered = vi.fn();
    const delayed = async () => {
      entered();
      await pending.promise;
    };
    const provider: MemoryProviderHandle = {
      capabilities: {
        sources: ["memory"],
        pagination: false,
        candidates: ["project"],
        projectFilter: false,
      },
      search: vi.fn(),
      get: vi.fn(),
      health: vi.fn(),
      candidates: runtimeMocks.listCurated,
      close: vi.fn(async () => {
        if (stage === "close") {
          await delayed();
        }
      }),
    };
    const manager = { close: vi.fn(), listCuratedProjectCandidates: runtimeMocks.listCurated };
    runtimeMocks.getManager.mockResolvedValue({ manager });
    runtimeMocks.listCurated.mockImplementation(async () => {
      if (legacy || stage === "native") {
        await delayed();
      }
      return legacy ? entries : { hits: nativeEntries };
    });
    runtimeMocks.getProvider.mockResolvedValue({ provider });
    if (stage === "open" || elapsedClock) {
      runtimeMocks.getProvider.mockImplementation(
        async ({ context }: { context: MemoryCallerContext }) => {
          if (stage === "open") {
            await delayed();
          }
          return await settleMemoryProviderOpen({ provider }, "records", context, context, provider);
        },
      );
    }
    const caller = new AbortController();
    const reason = new Error("Synthetic caller cancellation");
    const outcomes: unknown[] = [];
    const stop = onTrustedInternalDiagnosticEvent((event) => outcomes.push(event), {
      include: ["diagnostic.phase.completed"],
    });
    const preparation = bootstrap({ context: recallCaller(caller) });
    try {
      await vi.advanceTimersByTimeAsync(0);
      expect(entered).toHaveBeenCalledTimes(diagnosticBoundary ? 0 : 1);
      const callerCancelled = stopReason === "caller cancellation";
      if (callerCancelled) {
        caller.abort(reason);
      } else if (!elapsedClock) {
        await vi.advanceTimersByTimeAsync(1_000);
      } else if (!diagnosticBoundary) {
        clock?.mockReturnValue(1_000);
        pending.resolve();
        await vi.advanceTimersByTimeAsync(0);
      }
      await expect(preparation).resolves.toEqual([]);
      expect(outcomes).toEqual(
        callerCancelled
          ? []
          : [
              expect.objectContaining({
                type: "diagnostic.phase.completed",
                name: "project-memory.recall",
                details: { outcome: "skipped", reason: "budget_exceeded", budgetMs: 1_000 },
              }),
            ],
      );
      expect(caller.signal.aborted).toBe(callerCancelled);
      expect(logMocks.warn).toHaveBeenCalledTimes(callerCancelled ? 0 : 1);
      if (!legacy) {
        const context: MemoryCallerContext = runtimeMocks.getProvider.mock.calls[0]![0].context;
        expect(context.signal?.aborted).toBe(!elapsedClock);
        expect(() => context.assertCurrent()).toThrow();
        if (callerCancelled) {
          expect(context.signal?.reason).toBe(reason);
        }
      }
      pending.resolve();
      await vi.advanceTimersByTimeAsync(0);
      const deniedBeforeRead =
        stage === "open" || stage === "candidate marker" || stage === "bound admission marker";
      expect(runtimeMocks.listCurated).toHaveBeenCalledTimes(deniedBeforeRead ? 0 : 1);
      expect(provider.close).toHaveBeenCalledTimes(legacy ? 0 : 1);
      expect(manager.close).not.toHaveBeenCalled();
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      stop();
      pending.resolve();
      await preparation;
      diagnostics?.mockRestore();
      clock?.mockRestore();
      vi.useRealTimers();
    }
  },
);
