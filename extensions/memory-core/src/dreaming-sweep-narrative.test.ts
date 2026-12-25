import fs from "node:fs/promises";
import path from "node:path";
import type { OpenClawConfig } from "openclaw/plugin-sdk/config-contracts";
import { RequestScopedSubagentRuntimeError } from "openclaw/plugin-sdk/error-runtime";
import { createDeferred } from "openclaw/plugin-sdk/extension-shared";
import { listMemoryArtifactProvenance } from "openclaw/plugin-sdk/memory-core-host-runtime-core";
import * as dreamingStatus from "openclaw/plugin-sdk/memory-core-host-status";
import type { OpenClawPluginServiceContext } from "openclaw/plugin-sdk/plugin-entry";
import {
  createTestPluginApi,
  createTestPluginServiceScheduler,
} from "openclaw/plugin-sdk/plugin-test-api";
import {
  createPluginRecord,
  createPluginRegistry,
  createPluginRuntimeMock,
  disposePluginRegistryInstances,
} from "openclaw/plugin-sdk/plugin-test-runtime";
import {
  clearRuntimeConfigSnapshot,
  setRuntimeConfigSnapshot,
} from "openclaw/plugin-sdk/runtime-config-snapshot";
import { afterEach, describe, expect, it, vi } from "vitest";
import { appendNarrativeEntry } from "./dreaming-dreams-file.js";
import * as dreamingEvents from "./dreaming-events.js";
import * as dreamingMarkdown from "./dreaming-markdown.js";
import * as narrative from "./dreaming-narrative.js";
import type { DreamingCompletion } from "./dreaming-narrative.js";
import * as sweepPhases from "./dreaming-sweep-phases.js";
import { registerShortTermPromotionDreaming } from "./dreaming.js";
import { recordMemoryEntryOrigins } from "./memory-entry-origins.js";
import { forgetMemoryEntries } from "./memory-forget.js";
import * as promotion from "./short-term-promotion.js";
import {
  configureMemoryCoreDreamingStateForTests,
  createMemoryCoreTestHarness,
  createPromotionCandidateForTest,
  shortTermTestState,
} from "./test-helpers.js";

vi.mock("openclaw/plugin-sdk/memory-core-host-runtime-core", { spy: true });

const { MEMORY_DREAMING_SYSTEM_EVENT_TEXT } = dreamingStatus;
const { createTempWorkspace } = createMemoryCoreTestHarness();
const backgroundOwners = new Set<ReturnType<typeof createPluginRegistry>>();
const NOW_MS = Date.parse("2026-04-05T10:00:00.000Z");
const DAY = "2026-04-05";
const FRAGMENT = "Move archive backups to encrypted cold storage.";
const LASTING = "Memories that crystallized into something lasting";
type CompletionInput = Parameters<DreamingCompletion["complete"]>[0];
type BeforeReply = (
  event: { cleanedBody: string },
  context: { trigger: string; agentId: string; workspaceDir: string; sessionKey: string },
) => Promise<unknown>;

const execution = (model: string) => ({ execution: { model }, limit: 10 });
const logText = (mock: ReturnType<typeof vi.fn>) => mock.mock.calls.flat().join("\n");
const expectHandled = (result: unknown, status = "processed") =>
  expect(result).toEqual({ handled: true, reason: `memory-core: short-term dreaming ${status}` });

afterEach(async () => {
  await Promise.all(
    [...backgroundOwners].map(async (owner) => {
      const result = await disposePluginRegistryInstances(owner.registry);
      expect(result.failures).toEqual([]);
    }),
  );
  backgroundOwners.clear();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  clearRuntimeConfigSnapshot();
});

async function createSweep(
  options: {
    promote?: boolean;
    empty?: boolean;
    narrativeError?: Error;
    failDeepReport?: boolean;
    failRemReport?: boolean;
    narrativeGate?: Promise<void>;
    timeoutSeconds?: number | null;
    triggerAgentId?: string;
    managedBackground?: boolean;
    remLookbackDays?: number;
  } = {},
) {
  const workspaceDir = await createTempWorkspace("sweep-narrative-");
  vi.stubEnv("OPENCLAW_STATE_DIR", path.join(workspaceDir, ".state"));
  clearRuntimeConfigSnapshot();
  await configureMemoryCoreDreamingStateForTests();
  vi.spyOn(Date, "now").mockReturnValue(NOW_MS);
  vi.mocked(listMemoryArtifactProvenance).mockResolvedValue([]);
  if (!options.empty) {
    await fs.mkdir(path.join(workspaceDir, "memory"), { recursive: true });
    await fs.writeFile(
      path.join(workspaceDir, "memory", `${DAY}.md`),
      `# ${DAY}\n\n- ${FRAGMENT}\n`,
    );
  }
  if (options.failDeepReport || options.failRemReport) {
    await fs.mkdir(path.join(workspaceDir, "memory", "dreaming"), { recursive: true });
    // Fail a real report writer after its preceding phase has prepared inputs.
    const phase = options.failRemReport ? "rem" : "deep";
    await fs.writeFile(path.join(workspaceDir, "memory", "dreaming", phase), "not a directory");
  }
  const agentId = options.triggerAgentId ?? "main";
  const config: OpenClawConfig = {
    agents: {
      defaults: {
        workspace: workspaceDir,
        ...(options.timeoutSeconds === null
          ? {}
          : { timeoutSeconds: options.timeoutSeconds ?? 180 }),
      },
      entries: {
        main: { workspace: workspaceDir },
        ...(agentId === "main" ? {} : { [agentId]: { workspace: workspaceDir } }),
      },
    },
    plugins: {
      entries: {
        "memory-core": {
          config: {
            dreaming: {
              enabled: true,
              timezone: "UTC",
              storage: { mode: "separate", separateReports: true },
              phases: {
                light: {
                  ...execution("anthropic/claude-haiku-4-5"),
                  enabled: true,
                  lookbackDays: 2,
                },
                rem: {
                  ...execution("xai/grok-4.1-fast"),
                  enabled: true,
                  lookbackDays: options.remLookbackDays ?? 2,
                  minPatternStrength: 0,
                },
                deep: {
                  ...execution("openai/gpt-5.4"),
                  minScore: options.promote ? 0 : 1,
                  minRecallCount: options.promote ? 0 : 100,
                  minUniqueQueries: 0,
                },
              },
            },
          },
        },
      },
    },
  };
  setRuntimeConfigSnapshot(config);
  const narratives: CompletionInput[] = [];
  const consolidations: CompletionInput[] = [];
  const complete = vi.fn(async (input: CompletionInput) => {
    if (!input.extraSystemPrompt?.includes("You are keeping a dream diary")) {
      // Deliberately use the real append-only promotion fallback, not a fabricated plan.
      consolidations.push(input);
      return { text: "" };
    }
    narratives.push(input);
    await options.narrativeGate;
    if (options.narrativeError) {
      throw options.narrativeError;
    }
    // Different replies make duplicate publications observable even without exact-text dedupe.
    return { text: `The archive glowed softly, entry ${narratives.length}.` };
  });

  const logger = { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() };
  const unexpectedSessionCall = vi.fn(async () => {
    throw new Error("Unexpected session-based subagent call");
  });
  const on = vi.fn();
  const registerService =
    vi.fn<Parameters<typeof registerShortTermPromotionDreaming>[0]["registerService"]>();
  const baseApi = createTestPluginApi({ config, logger, pluginConfig: {} });
  if (options.managedBackground) {
    const owner = createPluginRegistry({
      logger,
      runtime: createPluginRuntimeMock(),
      activateGlobalSideEffects: false,
    });
    const record = createPluginRecord({ id: "memory-core" });
    owner.registry.plugins.push(record);
    baseApi.lifecycle = owner.createApi(record, { config }).lifecycle;
    backgroundOwners.add(owner);
    await baseApi.lifecycle.runInBackgroundContext!(() =>
      configureMemoryCoreDreamingStateForTests(),
    );
  }
  const agent = createPluginRuntimeMock().agent;
  const resolveTimeout = vi.mocked(agent.resolveAgentTimeoutMs).mockReturnValue(180_000);
  registerShortTermPromotionDreaming({
    ...baseApi,
    runtime: {
      ...baseApi.runtime,
      agent,
      subagent: {
        complete,
        forkSession: unexpectedSessionCall,
        runForkedTurn: unexpectedSessionCall,
        run: unexpectedSessionCall,
        waitForRun: unexpectedSessionCall,
        getSessionMessages: unexpectedSessionCall,
        deleteSession: unexpectedSessionCall,
      },
    },
    on,
    registerService,
  });
  const registration = on.mock.calls.find(([name]) => name === "before_agent_reply");
  if (!registration) {
    throw new Error("dreaming trigger hook was not registered");
  }
  const beforeReply = registration[1] as BeforeReply;
  const run = async (
    trigger: "heartbeat" | "cron" = "heartbeat",
    reportProgress?: (detail?: string) => void,
  ) => {
    const sessionKey = `agent:${agentId}:main`;
    return await beforeReply(
      { cleanedBody: MEMORY_DREAMING_SYSTEM_EVENT_TEXT },
      {
        trigger,
        agentId,
        workspaceDir,
        sessionKey,
        ...(reportProgress ? { reportProgress } : {}),
      },
    );
  };
  const readDreams = () =>
    fs.readFile(path.join(workspaceDir, "DREAMS.md"), "utf8").catch((error: unknown) => {
      if (error instanceof Error && "code" in error && error.code === "ENOENT") {
        return "";
      }
      throw error;
    });
  const service = registerService.mock.calls.find(
    ([entry]) => entry.id === "memory-core-dreaming",
  )?.[0];
  if (!service?.stop || service.apiVersion !== 2) {
    throw new Error("dreaming service lifecycle was not registered");
  }
  const serviceContext = {
    config,
    workspaceDir,
    stateDir: path.join(workspaceDir, ".state"),
    logger,
    scheduler: createTestPluginServiceScheduler(),
  } satisfies OpenClawPluginServiceContext;
  return {
    workspaceDir,
    config,
    narratives,
    consolidations,
    resolveTimeout,
    logger,
    run,
    readDreams,
    service,
    serviceContext,
    readReport: (phase: string) =>
      fs.readFile(path.join(workspaceDir, "memory", "dreaming", phase, `${DAY}.md`), "utf8"),
  };
}

function expectNarrative(sweep: Awaited<ReturnType<typeof createSweep>>, model?: string) {
  expect(sweep.narratives).toHaveLength(1);
  const input = sweep.narratives[0];
  expect(input?.message).toContain(FRAGMENT);
  if (model) {
    expect(input?.model).toBe(model);
  }
  return input;
}

function diaryEntryCount(dreams: string): number {
  const diary =
    dreams
      .split("<!-- openclaw:dreaming:diary:start -->")[1]
      ?.split("<!-- openclaw:dreaming:diary:end -->")[0] ?? "";
  return diary.match(/\n---\n/g)?.length ?? 0;
}

describe("dreaming sweep diary publication", () => {
  it.each(["heartbeat", "cron"] as const)(
    "uses the triggering agent and configured narrative budget on a shared workspace (%s)",
    async (trigger) => {
      const sweep = await createSweep({
        triggerAgentId: "researcher",
        timeoutSeconds: 75,
        managedBackground: trigger === "cron",
      });
      sweep.resolveTimeout.mockReturnValue(75_000);
      if (trigger === "cron") {
        await sweep.service.start(sweep.serviceContext);
      }
      try {
        expectHandled(await sweep.run(trigger));
        expect(expectNarrative(sweep)).toMatchObject({
          agentId: "researcher",
          timeoutMs: 75_000,
        });
        expect(sweep.resolveTimeout).toHaveBeenCalledWith({ cfg: sweep.config });
      } finally {
        if (trigger === "cron") {
          await sweep.service.stop?.(sweep.serviceContext);
        }
      }
      expect(diaryEntryCount(await sweep.readDreams())).toBe(1);
    },
  );

  it("retains the bounded consolidation timeout when agents.defaults.timeoutSeconds is absent", async () => {
    const sweep = await createSweep({ promote: true, timeoutSeconds: null });

    expectHandled(await sweep.run());
    const narrativeRequest = expectNarrative(sweep, "openai/gpt-5.4");
    expect(narrativeRequest).toMatchObject({ timeoutMs: 180_000 });
    expect(sweep.consolidations).toHaveLength(1);
    expect(sweep.consolidations[0]).toMatchObject({ timeoutMs: 60_000 });
  });

  it.each([false, true])(
    "publishes one entry for Light/REM with deep promotion=%s",
    async (promote) => {
      const sweep = await createSweep({ promote });
      const previousEntry = "The cobalt archive opened quietly yesterday.";
      if (!promote) {
        await appendNarrativeEntry({
          workspaceDir: sweep.workspaceDir,
          narrative: previousEntry,
          nowMs: NOW_MS - 60_000,
          timezone: "UTC",
        });
      }
      expectHandled(await sweep.run());
      const narrativeRequest = expectNarrative(
        sweep,
        promote ? "openai/gpt-5.4" : "xai/grok-4.1-fast",
      );
      expect(narrativeRequest).toMatchObject({ agentId: "main", timeoutMs: 180_000 });
      if (promote) {
        expect(sweep.consolidations).toHaveLength(1);
        expect(sweep.consolidations[0]).toMatchObject({ timeoutMs: 180_000 });
      } else {
        expect(sweep.consolidations).toHaveLength(0);
      }
      expect(sweep.resolveTimeout).toHaveBeenCalledWith({ cfg: sweep.config });
      expect(narrativeRequest?.message).toContain(`Current sweep: ${DAY}`);
      if (!promote) {
        expect(narrativeRequest?.message).toContain(previousEntry);
      }
      const dreams = await sweep.readDreams();
      expect(diaryEntryCount(dreams)).toBe(promote ? 1 : 2);
      expect(dreams).toContain("The archive glowed softly, entry 1.");
      expect(await sweep.readReport("light")).toContain(FRAGMENT);
      expect(await sweep.readReport("rem")).toContain("Theme:");
      const signals = await shortTermTestState.readPhaseSignalStore(
        sweep.workspaceDir,
        new Date(NOW_MS).toISOString(),
      );
      expect(Object.values(signals.entries)).toEqual([
        expect.objectContaining({
          lightHits: 1,
          lastRemConsideredAt: new Date(NOW_MS).toISOString(),
        }),
      ]);
      if (promote) {
        expect(narrativeRequest?.message).toContain(LASTING);
        expect(await fs.readFile(path.join(sweep.workspaceDir, "MEMORY.md"), "utf8")).toContain(
          FRAGMENT,
        );
        expect(await sweep.readReport("deep")).toContain("Promoted 1 candidate(s)");
      } else {
        expect(narrativeRequest?.message).not.toContain(LASTING);
      }
    },
  );

  it.each([
    { label: "completion fails", error: new Error("synthetic completion failure") },
    { label: "completion is request-scoped", error: new RequestScopedSubagentRuntimeError() },
  ])("writes one generic fallback when $label", async ({ error }) => {
    const sweep = await createSweep({ narrativeError: error });
    expectHandled(await sweep.run(), "degraded");
    expect(sweep.narratives).toHaveLength(1);
    const dreams = await sweep.readDreams();
    expect(diaryEntryCount(dreams)).toBe(1);
    expect(dreams).toContain("A memory trace surfaced, but details were unavailable in this run.");
    expect(dreams).not.toContain(FRAGMENT);
    expect(logText(sweep.logger.warn)).toContain("failed=0, degraded=1, narrativesPending=0");
  });

  it("still publishes the prepared Light/REM entry when the deep report fails", async () => {
    const sweep = await createSweep({ promote: true, failDeepReport: true });
    await sweep.run();
    expect(logText(sweep.logger.error)).toContain("dreaming promotion failed");
    expect(logText(sweep.logger.warn)).toContain("failed=1, degraded=0, narrativesPending=0");
    expect(expectNarrative(sweep)?.message).toContain(LASTING);
    expect(diaryEntryCount(await sweep.readDreams())).toBe(1);
  });

  it("publishes prepared Light material when REM report publication fails", async () => {
    const sweep = await createSweep({ failRemReport: true });
    await sweep.run();
    const error = logText(sweep.logger.error);
    expect(error).toContain("rem dreaming failed");
    expect(error).toContain("(while writing the phase report)");
    expect(logText(sweep.logger.warn)).toContain("failed=1, degraded=0, narrativesPending=0");
    expectNarrative(sweep, "anthropic/claude-haiku-4-5");
    expect(diaryEntryCount(await sweep.readDreams())).toBe(1);
  });

  it.each([false, true])("settles the detached diary with Forget=%s", async (forget) => {
    const publish = createDeferred<void>();
    const sweep = await createSweep({ narrativeGate: publish.promise, managedBackground: true });
    // Cron management is optional; starting without it admits no timers or fake scheduler work.
    await sweep.service.start(sweep.serviceContext);
    let stopped = false;
    let stopping: Promise<void> | undefined;
    try {
      expectHandled(await sweep.run("cron"));
      expect(logText(sweep.logger.info)).toContain("narrativesPending=1");
      expectNarrative(sweep);
      stopping = Promise.resolve(sweep.service.stop?.(sweep.serviceContext)).then(() => {
        stopped = true;
      });
      if (forget) {
        const store = await shortTermTestState.readRecallStore(
          sweep.workspaceDir,
          new Date(NOW_MS).toISOString(),
        );
        const entries = Object.values(store.entries).filter((entry) => entry.snippet === FRAGMENT);
        expect(entries).toHaveLength(1);
        const entryKeys = entries.map((entry) => entry.key);
        const sessionId = "pending-diary-source";
        await recordMemoryEntryOrigins({
          agentId: "main",
          origins: entryKeys.map((entryKey) => ({
            entryKey,
            agentId: "main",
            sessionId,
            sessionKey: "agent:main:main",
            originClass: "owner",
            observedAt: NOW_MS,
          })),
        });
        const forgotten = await forgetMemoryEntries({
          cfg: sweep.config,
          agentId: "main",
          sessionIds: [sessionId],
        });
        expect(forgotten).toMatchObject({
          entryKeys,
          artifacts: { shortTermEntries: 1 },
          refusals: [],
        });
      }
      const dreams = await sweep.readDreams();
      expect(diaryEntryCount(dreams)).toBe(0);
      expect(stopped).toBe(false);
    } finally {
      publish.resolve();
      await (stopping ?? sweep.service.stop?.(sweep.serviceContext));
    }
    expect(stopped).toBe(true);
    const dreams = await sweep.readDreams();
    expect(diaryEntryCount(dreams)).toBe(forget ? 0 : 1);
    if (forget) {
      expect(dreams).not.toContain("The archive glowed softly, entry 1.");
      expect(logText(sweep.logger.info)).toContain("narrative publication skipped");
    } else {
      expect(dreams).toContain("The archive glowed softly, entry 1.");
    }
    expect(sweep.narratives).toHaveLength(1);
  });

  it("publishes the entry when REM ingestion fills a full recall store", async () => {
    const sweep = await createSweep({ remLookbackDays: 20 });
    const recalledAt = new Date(NOW_MS - 60 * 60_000).toISOString();
    // Light picks repeated recalls first; retention evicts them first because the
    // other entries also recur in daily notes.
    const recalls = Array.from({ length: 512 }, (_, index) => ({
      key: `memory:recall:${String(index).padStart(3, "0")}`,
      path: `memory/${DAY}.md`,
      startLine: 1,
      endLine: 1,
      source: "memory",
      snippet: `Stored observation ${index}.`,
      recallCount: index < 10 ? 2 : 1,
      dailyCount: index < 10 ? 0 : 5,
      groundedCount: 0,
      totalScore: 0.9,
      maxScore: 0.9,
      firstRecalledAt: recalledAt,
      lastRecalledAt: recalledAt,
      queryHashes: [],
      recallDays: [DAY],
      conceptTags: [],
    }));
    await shortTermTestState.writeRawRecallStore(sweep.workspaceDir, {
      version: 1,
      updatedAt: new Date(NOW_MS).toISOString(),
      entries: Object.fromEntries(recalls.map((entry) => [entry.key, entry])),
    });
    // Only REM's lookback reaches this note, so its recalls arrive after Light's ingestion.
    await fs.writeFile(
      path.join(sweep.workspaceDir, "memory", "2026-03-19.md"),
      Array.from(
        { length: 12 },
        (_, index) => `- Archived ledger item ${index + 1} has enough detail to create a chunk.\n`,
      ).join("\n"),
    );

    expectHandled(await sweep.run());
    expectNarrative(sweep);
    expect(diaryEntryCount(await sweep.readDreams())).toBe(1);
  });

  it.each([
    {
      trigger: "heartbeat",
      repairCounts: [0, 0, 0],
      removedStaleLock: false,
      repairSummary: "rewrote recall store",
    },
    {
      trigger: "cron",
      repairCounts: [2, 3, 4],
      removedStaleLock: true,
      repairSummary:
        "rewrote recall store (-2 invalid, -3 dangling, -4 overflow), removed stale promotion lock",
    },
  ] as const)(
    "keeps Dreaming reports bounded after removing the startup plugin config ($repairSummary)",
    async ({ trigger, repairCounts, removedStaleLock, repairSummary }) => {
      const [removedInvalidEntries, removedDanglingEntries, removedOverflowEntries] = repairCounts;
      const workspaceDir = "/synthetic/dreaming-report";
      const current = { agents: { entries: { main: { workspace: workspaceDir } } } };
      const startup: OpenClawConfig = {
        ...current,
        plugins: { entries: { "memory-core": { config: { dreaming: { enabled: false } } } } },
      };
      const rejected = createPromotionCandidateForTest({
        path: "memory/fixture-rejected.md",
        snippet: "Synthetic rejected note.",
      });
      const promoted = createPromotionCandidateForTest({
        path: "memory/fixture-promoted.md",
        snippet: "Synthetic promoted note.",
      });
      vi.spyOn(dreamingStatus, "resolveMemoryDreamingWorkspaces").mockReturnValue([
        { workspaceDir, agentIds: ["main"] },
      ]);
      vi.spyOn(sweepPhases, "runDreamingSweepPhases").mockResolvedValue({
        narratives: [],
        failed: false,
      });
      vi.spyOn(promotion, "repairShortTermPromotionArtifacts").mockResolvedValue({
        changed: true,
        rewroteStore: true,
        removedInvalidEntries,
        removedDanglingEntries,
        removedOverflowEntries,
        removedStaleLock,
      });
      vi.spyOn(promotion, "rankShortTermPromotionCandidates").mockResolvedValue([
        rejected,
        promoted,
      ]);
      vi.spyOn(promotion, "applyShortTermPromotions").mockResolvedValue({
        memoryPath: path.join(workspaceDir, "MEMORY.md"),
        applied: 1,
        appended: 1,
        reconciledExisting: 0,
        appliedCandidates: [promoted],
        rejectedCandidates: [
          {
            candidate: rejected,
            reason: "Synthetic internal detail.",
            category: "consolidation origin/session",
          },
        ],
        compactedSections: 0,
        compactedDates: [],
      });
      const writeFailureEvent = vi
        .spyOn(dreamingEvents, "appendFailedDreamingEvent")
        .mockResolvedValue(undefined);
      const writeFallback = vi
        .spyOn(narrative, "appendFallbackNarrativeEntry")
        .mockResolvedValue(undefined);
      vi.spyOn(narrative, "runDreamNarrative").mockResolvedValue({ status: "completed" });
      const writeReport = vi
        .spyOn(dreamingMarkdown, "writeDeepDreamingReport")
        .mockResolvedValue(undefined);
      const currentConfig = vi.fn(() => current);
      const runtime = createPluginRuntimeMock({ config: { current: currentConfig } });
      const on = vi.fn();
      const logger = { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() };
      registerShortTermPromotionDreaming(
        createTestPluginApi({ config: startup, runtime, on, logger }),
      );
      const registration = on.mock.calls.find(([name]) => name === "before_agent_reply");
      expect(registration).toBeDefined();
      const beforeReply = registration![1] as BeforeReply;
      expectHandled(
        await beforeReply(
          { cleanedBody: MEMORY_DREAMING_SYSTEM_EVENT_TEXT },
          { trigger, workspaceDir, agentId: "main", sessionKey: "agent:main:main" },
        ),
      );

      expect(currentConfig).toHaveBeenCalled();
      expect(logger.error).not.toHaveBeenCalled();
      expect(writeFailureEvent).not.toHaveBeenCalled();
      expect(writeFallback).not.toHaveBeenCalled();
      expect(logger.info).toHaveBeenCalledWith(
        `memory-core: normalized recall artifacts before dreaming (${repairSummary}) ` +
          `[workspace=${workspaceDir}].`,
      );
      expect(writeReport).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({
          workspaceDir,
          hasContent: true,
          bodyLines: [
            `- Repaired recall artifacts: ${repairSummary}.`,
            "- Ranked 2 candidate(s) for durable promotion.",
            "- Promoted 1 candidate(s) into MEMORY.md.",
            "- Not promoted: 1 candidate(s) (consolidation origin/session: 1).",
          ],
        }),
      );
      expect(runtime.subagent.complete).not.toHaveBeenCalled();
    },
  );

  it("does not create workspace memory or a diary for an empty sweep", async () => {
    const sweep = await createSweep({ empty: true });
    expectHandled(await sweep.run());
    expect(sweep.narratives).toHaveLength(0);
    expect(sweep.logger.error).not.toHaveBeenCalled();
    await expect(fs.access(path.join(sweep.workspaceDir, "memory"))).rejects.toMatchObject({
      code: "ENOENT",
    });
    await expect(fs.access(path.join(sweep.workspaceDir, "DREAMS.md"))).rejects.toMatchObject({
      code: "ENOENT",
    });
  });

  it("reports semantic progress across ingestion, phases, and workspace completion when provided", async () => {
    const sweep = await createSweep();
    const progressDetails: Array<string | undefined> = [];
    expectHandled(await sweep.run("cron", (detail) => progressDetails.push(detail)));
    expect(progressDetails).toContain("dreaming:light:ingest");
    expect(progressDetails).toContain("dreaming:rem:ingest");
    expect(progressDetails).toContain("dreaming:light:prepare");
    expect(progressDetails).toContain("dreaming:rem:prepare");
    expect(progressDetails).toContain("dreaming:deep:rank");
    expect(progressDetails).toContain("dreaming:deep:promote");
    expect(progressDetails).toContain("dreaming:workspace_done");
  });
});
