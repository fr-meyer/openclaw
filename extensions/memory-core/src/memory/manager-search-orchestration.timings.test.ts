import {
  createMemorySearchDeadlineControl,
  MEMORY_SEARCH_DEADLINE_CONTROL,
} from "openclaw/plugin-sdk/memory-core-host-engine-storage";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import * as workers from "./manager-cpu-worker-runtime.js";
import { MemorySearchOrchestration } from "./manager-search-orchestration.js";

const info = vi.hoisted(() => vi.fn<(message: string) => void>());
vi.mock("openclaw/plugin-sdk/memory-core-host-engine-foundation", async (original) => {
  const actual =
    await original<typeof import("openclaw/plugin-sdk/memory-core-host-engine-foundation")>();
  return {
    ...actual,
    createSubsystemLogger: (...args: Parameters<typeof actual.createSubsystemLogger>) => ({
      ...actual.createSubsystemLogger(...args),
      info,
    }),
  };
});

const flag = "memory.search.timings";
function events() {
  return info.mock.calls.flatMap(([line]) =>
    line.startsWith(flag + " ")
      ? [
          JSON.parse(line.slice(flag.length + 1)) as {
            id: string;
            phase: string;
            name: string;
            durationMs: number;
          },
        ]
      : [],
  );
}

function hit(id: string, score: number) {
  return {
    id,
    score,
    source: "memory" as const,
    path: `memory/${id}.md`,
    startLine: 1,
    endLine: 1,
    snippet: id,
  };
}

beforeEach(() => {
  info.mockClear();
  vi.stubEnv("OPENCLAW_DIAGNOSTICS", undefined);
  vi.useFakeTimers({ toFake: ["performance", "setTimeout", "clearTimeout"] });
  vi.spyOn(workers, "runMemoryKeywordSearch").mockImplementation(async () => ({
    kind: "keyword" as const,
    body: {
      rows: [hit("elm", 0.5), hit("ash", 0.9), hit("oak", 0.7)].map((row) =>
        Object.assign(row, { hasBodyMatch: true as const, textScore: row.score }),
      ),
    },
    path: { rows: [] },
  }));
  vi.spyOn(workers, "runMemoryRecallMetadata").mockImplementation(async (_target, query) => ({
    kind: "recall-metadata" as const,
    rows: new Map(
      query.candidates.map(({ id }) => [
        id,
        { id, importance: null, triggers: null, project_key: null },
      ]),
    ),
    sourceMtimes: { memory: new Map(), sessions: new Map() },
  }));
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.useRealTimers();
});

type Mode = "hybrid" | "lexical" | "vector";

function fixture(mode: Mode, timed: boolean) {
  const caller = new AbortController();
  const deadline = createMemorySearchDeadlineControl();
  const embed = vi.fn(async (..._args: unknown[]) => {
    vi.advanceTimersByTime(7);
    return [1, 0];
  });
  const vector = vi.fn(async (..._args: unknown[]) => {
    const results = [hit("ash", 0.4), hit("elm", 0.1), hit("oak", 0.95)];
    return { results, candidates: results };
  });
  const manager: MemorySearchOrchestration = Object.create(MemorySearchOrchestration.prototype);
  Object.assign(manager, {
    cfg: { diagnostics: { flags: timed ? [flag] : [] } },
    agentId: "example",
    activeManagerOperations: 0,
    managerIdleWaiters: new Set(),
    publishedDatabase: {
      isOpen: true,
      fts: { enabled: true, available: true },
      refreshFacts: async () => {},
      facts: { hasIndexedChunks: true },
    },
    settings: {
      store: { databasePath: "synthetic-memory.sqlite", fts: { tokenizer: "unicode61" } },
      searchSources: ["memory"],
      query: {
        minScore: 0,
        maxResults: 2,
        hybrid: {
          enabled: mode === "hybrid",
          candidateMultiplier: 2,
          vectorWeight: 0.8,
          textWeight: 0.2,
          temporalDecay: { enabled: false },
          mmr: { enabled: false },
        },
      },
    },
    provider: { id: "fixture", model: "synthetic" },
    providerInitialized: true,
    providerRequirement: { mode: "optional" },
    ensureEmbeddingProviderForSearch: async () => false,
    refreshIndexIdentityDirty: () => ({ status: "valid" }),
    resolveProviderIndexIdentities: () => [],
    acquireProviderUse: () => () => {},
    embedQueryWithRetry: embed,
    searchVector: vector,
  });
  const partial = vi.fn();
  const run = () =>
    manager.search("trees", {
      lexicalOnly: mode === "lexical",
      signal: caller.signal,
      [MEMORY_SEARCH_DEADLINE_CONTROL]: deadline,
      onPartialResults: partial,
    });
  return { run, partial, caller, deadline, embed, vector };
}

it.each(["hybrid", "lexical", "vector"] as const)(
  "observes %s search without changing the ordered window",
  async (mode) => {
    const plain = fixture(mode, false);
    const baseline = await plain.run();
    expect(events()).toEqual([]);
    const timed = fixture(mode, true);
    const results = await timed.run();
    expect(results).toEqual(baseline);
    expect(results.map((result) => result.path)).toEqual(
      mode === "lexical" ? ["memory/ash.md", "memory/oak.md"] : ["memory/oak.md", "memory/ash.md"],
    );
    expect(timed.partial.mock.calls).toEqual(plain.partial.mock.calls);
    expect(timed.partial).toHaveBeenCalledTimes(mode === "hybrid" ? 1 : 0);
    if (mode === "hybrid") {
      expect(timed.partial).toHaveBeenCalledWith([
        expect.objectContaining({ path: "memory/ash.md" }),
        expect.objectContaining({ path: "memory/oak.md" }),
      ]);
    }
    const log = events();
    expect(new Set(log.map((event) => event.id)).size).toBe(1);
    expect(log.map(({ phase, name }) => `${phase}:${name}`)).toEqual([
      "query:start",
      "index:start",
      ...(mode === "vector" ? [] : ["keyword-full:start", "keyword-full:done"]),
      "index:done",
      "provider-ready:start",
      "provider-ready:done",
      ...(mode === "vector" ? [] : ["keyword-metadata:start", "keyword-metadata:done"]),
      ...(mode === "hybrid" ? ["rank:start", "rank:done"] : []),
      ...(mode === "lexical"
        ? []
        : ["embedding:start", "embedding:done", "vector:start", "vector:done"]),
      "rank:start",
      "rank:done",
      "query:final",
    ]);
    expect(log.at(-1)?.durationMs).toBe(mode === "lexical" ? 0 : 7);
    expect(workers.runMemoryKeywordSearch).toHaveBeenCalledTimes(mode === "vector" ? 0 : 2);
    if (mode !== "lexical") {
      expect(timed.embed.mock.calls[0]?.[1]).toBe(timed.caller.signal);
      expect(timed.embed.mock.calls[0]?.[4]).toBe(timed.deadline);
      expect(timed.vector.mock.calls[0]?.at(-1)).toBe(timed.caller.signal);
    }
  },
);

it("closes the timing stream at cancellation and preserves the caller error", async () => {
  const timed = fixture("vector", true);
  const reason = new Error("cancel synthetic search");
  timed.embed.mockImplementationOnce(async () => {
    timed.caller.abort(reason);
    throw reason;
  });
  await expect(timed.run()).rejects.toBe(reason);
  expect(timed.vector).not.toHaveBeenCalled();
  const log = events();
  expect(log.at(-1)).toMatchObject({ phase: "query", name: "abort" });
  expect(log.filter(({ name }) => name === "abort")).toHaveLength(1);
  expect(log.some(({ name }) => name === "final")).toBe(false);
});

it.each([false, true])("isolates a nested search with timings enabled = %s", async (enabled) => {
  const outer = fixture("vector", true);
  const inner = fixture("lexical", enabled);
  const nestedEvents: ReturnType<typeof events> = [];
  const nestedPaths: string[] = [];
  outer.embed.mockImplementationOnce(async () => {
    const before = events().length;
    const results = await inner.run();
    nestedPaths.push(...results.map((result) => result.path));
    nestedEvents.push(...events().slice(before));
    return [1, 0];
  });

  const results = await outer.run();
  expect(results.map((result) => result.path)).toEqual(["memory/oak.md", "memory/ash.md"]);
  expect(nestedPaths).toEqual(["memory/ash.md", "memory/oak.md"]);
  const log = events();
  const outerId = log[0]?.id;
  expect(outerId).toBeTruthy();
  expect(nestedEvents.some((event) => event.id === outerId)).toBe(false);
  expect(new Set(nestedEvents.map((event) => event.id)).size).toBe(enabled ? 1 : 0);
  if (enabled) {
    expect(nestedEvents[0]).toMatchObject({ phase: "query", name: "start" });
    expect(nestedEvents.at(-1)).toMatchObject({ phase: "query", name: "final" });
    expect(nestedEvents.filter(({ name }) => name === "start").map(({ phase }) => phase)).toEqual([
      "query",
      "index",
      "keyword-full",
      "provider-ready",
      "keyword-metadata",
      "rank",
    ]);
  }
  expect(
    log.filter(({ id }) => id === outerId).map(({ phase, name }) => `${phase}:${name}`),
  ).toEqual([
    "query:start",
    "index:start",
    "index:done",
    "provider-ready:start",
    "provider-ready:done",
    "embedding:start",
    "embedding:done",
    "vector:start",
    "vector:done",
    "rank:start",
    "rank:done",
    "query:final",
  ]);
  expect(log.at(-1)).toMatchObject({ id: outerId, phase: "query", name: "final" });
});
