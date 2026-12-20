import type { OpenClawConfig } from "openclaw/plugin-sdk/config-contracts";
import { MEMORY_DREAMING_SYSTEM_EVENT_TEXT } from "openclaw/plugin-sdk/memory-core-host-status";
import type { OpenClawPluginServiceContext } from "openclaw/plugin-sdk/plugin-entry";
import { createTestPluginServiceScheduler } from "openclaw/plugin-sdk/plugin-test-api";
import {
  createHookRunner,
  createPluginRecord,
  createPluginRegistry,
  createPluginRuntimeMock,
  disposePluginRegistryInstances,
} from "openclaw/plugin-sdk/plugin-test-runtime";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { registerShortTermPromotionDreaming } from "./dreaming.js";

const scrub = vi.hoisted(() =>
  vi.fn<typeof import("./dreaming-session-cleanup.js").scrubDreamingNarrativeArtifacts>(),
);
// mock-isolation: Hold cleanup I/O without touching agent storage; storage effects have their own suite.
vi.mock("./dreaming-session-cleanup.js", () => ({
  DREAMING_ORPHAN_MIN_AGE_MS: 300_000,
  scrubDreamingNarrativeArtifacts: scrub,
}));

beforeEach(() => {
  vi.useFakeTimers();
  scrub.mockReset().mockResolvedValue(undefined);
});

afterEach(() => vi.useRealTimers());

async function createStartedPlugin(
  options: {
    frequency?: string;
    getCron?: OpenClawPluginServiceContext["getCron"];
    currentConfig?: (startup: OpenClawConfig) => OpenClawConfig;
    register?: typeof registerShortTermPromotionDreaming;
  } = {},
) {
  const config: OpenClawConfig = {
    plugins: {
      entries: {
        "memory-core": {
          config: {
            dreaming: {
              enabled: options.frequency !== undefined,
              frequency: options.frequency,
            },
          },
        },
      },
    },
    agents: {
      entries: {
        main: { workspace: "/synthetic/main" },
        researcher: { workspace: "/synthetic/researcher" },
      },
    },
  };
  const logger = { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() };
  const builder = createPluginRegistry({
    logger,
    runtime: createPluginRuntimeMock({
      config: { current: () => options.currentConfig?.(config) ?? config },
    }),
    activateGlobalSideEffects: false,
  });
  const record = createPluginRecord({ id: "memory-core", origin: "bundled", kind: "memory" });
  builder.registry.plugins.push(record);
  (options.register ?? registerShortTermPromotionDreaming)(builder.createApi(record, { config }));
  const service = builder.registry.services.find(
    (entry) => entry.id === "memory-core-dreaming",
  )?.service;
  if (service?.apiVersion !== 2) {
    throw new Error("Expected the dreaming service");
  }
  const scheduler = createTestPluginServiceScheduler();
  const context = {
    config,
    stateDir: "/synthetic",
    logger,
    getCron: options.getCron ?? (() => undefined),
    scheduler,
  };
  await service.start(context);
  // Match the real hot-replacement owner: errors propagate, and each start hook has 5 seconds.
  const hooks = createHookRunner(builder.registry, {
    logger,
    catchErrors: false,
    voidHookTimeoutMsByHook: { gateway_start: 5_000 },
  });
  return {
    logger,
    hooks,
    start: () => hooks.runGatewayStart({ port: 0 }, context),
    stop: () => service.stop?.(context),
    async dispose() {
      await service.stop?.(context);
      await scheduler.stop();
      await disposePluginRegistryInstances(builder.registry, undefined, { cfg: config });
    },
  };
}

async function withBlockedCleanup(
  check: (
    plugin: Awaited<ReturnType<typeof createStartedPlugin>>,
    starting: Promise<void>,
    release: () => void,
  ) => Promise<void>,
  failure?: Error,
) {
  const entered = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  scrub.mockImplementationOnce(async () => {
    entered.resolve();
    await release.promise;
    if (failure) {
      throw failure;
    }
  });
  const plugin = await createStartedPlugin();
  const starting = plugin.start();
  try {
    await entered.promise;
    await check(plugin, starting, release.resolve);
  } finally {
    release.resolve();
    await starting;
    await plugin.dispose();
  }
}

function createSharedCron() {
  type Cron = NonNullable<ReturnType<NonNullable<OpenClawPluginServiceContext["getCron"]>>>;
  const jobs: Awaited<ReturnType<Cron["list"]>> = [];
  const cron: Cron = {
    list: vi.fn(async () => structuredClone(jobs)),
    async add(input) {
      jobs.push({
        ...input,
        id: "dreaming",
        schedule: { kind: "cron", expr: input.schedule.expr },
      });
    },
    async update(id, patch) {
      const job = jobs.find((entry) => entry.id === id);
      if (job) {
        const { schedule, ...rest } = patch;
        Object.assign(job, rest);
        if (schedule) {
          job.schedule = { kind: "cron", expr: schedule.expr };
        }
      }
    },
    async remove(id) {
      const index = jobs.findIndex((entry) => entry.id === id);
      if (index >= 0) {
        jobs.splice(index, 1);
      }
      return { removed: index >= 0 };
    },
    async removeStaleJobFamily() {
      return 0;
    },
  };
  return { cron, jobs };
}

describe("dreaming startup lifecycle", () => {
  it("keeps ordinary reply hooks out of managed Dreaming scheduling", async () => {
    const { cron, jobs } = createSharedCron();
    const plugin = await createStartedPlugin({ frequency: "0 3 * * *", getCron: () => cron });
    try {
      await vi.advanceTimersByTimeAsync(0);
      expect(cron.list).toHaveBeenCalledOnce();
      expect(jobs).toEqual([
        expect.objectContaining({
          declarationKey: "memory-core:memory-dreaming-promotion",
          enabled: true,
          schedule: { kind: "cron", expr: "0 3 * * *" },
          sessionTarget: "isolated",
          wakeMode: "now",
          payload: {
            kind: "agentTurn",
            message: MEMORY_DREAMING_SYSTEM_EVENT_TEXT,
            lightContext: true,
          },
          delivery: { mode: "none" },
        }),
      ]);
      const scheduled = structuredClone(jobs);

      for (const trigger of ["user", "heartbeat", "cron"] as const) {
        const context = { trigger, agentId: "main" };
        expect(plugin.hooks.hasHooks("before_agent_reply", context)).toBe(trigger !== "user");
        expect(
          await plugin.hooks.runBeforeAgentReply({ cleanedBody: "ordinary reminder" }, context),
        ).toBeUndefined();
      }

      await vi.advanceTimersByTimeAsync(1);
      expect(cron.list).toHaveBeenCalledOnce();
      expect(jobs).toEqual(scheduled);
    } finally {
      await plugin.dispose();
    }
  });

  it("orders different module generations so stale reconciliation cannot overwrite the successor", async () => {
    const { cron, jobs } = createSharedCron();
    const entered = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    vi.spyOn(cron, "list").mockImplementationOnce(async () => {
      entered.resolve();
      await release.promise;
      return structuredClone(jobs);
    });
    const old = await createStartedPlugin({ frequency: "0 3 * * *", getCron: () => cron });
    await entered.promise;
    vi.resetModules();
    const successorModule = await import("./dreaming.js");
    expect(successorModule.registerShortTermPromotionDreaming).not.toBe(
      registerShortTermPromotionDreaming,
    );
    const next = await createStartedPlugin({
      frequency: "0 4 * * *",
      getCron: () => cron,
      register: successorModule.registerShortTermPromotionDreaming,
    });
    try {
      await vi.advanceTimersByTimeAsync(0);
      release.resolve();
      await vi.advanceTimersByTimeAsync(0);
      expect(jobs).toHaveLength(1);
      expect(jobs[0]?.schedule).toMatchObject({ expr: "0 4 * * *" });
      await old.stop();
      await vi.advanceTimersByTimeAsync(60_000);
      expect(jobs[0]?.schedule).toMatchObject({ expr: "0 4 * * *" });
    } finally {
      release.resolve();
      await old.dispose();
      await next.dispose();
    }
  });

  it("restores predecessor maintenance when successor preparation rolls back", async () => {
    const { cron, jobs } = createSharedCron();
    const old = await createStartedPlugin({ frequency: "0 3 * * *", getCron: () => cron });
    await vi.advanceTimersByTimeAsync(0);
    const next = await createStartedPlugin({ frequency: "0 4 * * *", getCron: () => cron });
    try {
      await vi.advanceTimersByTimeAsync(0);
      expect(jobs[0]?.schedule).toMatchObject({ expr: "0 4 * * *" });
      await next.stop();
      await vi.advanceTimersByTimeAsync(0);
      expect(jobs[0]?.schedule).toMatchObject({ expr: "0 3 * * *" });
    } finally {
      await next.dispose();
      await old.dispose();
    }
  });

  it("warns once while cron is unavailable, then installs the schedule on a regular tick", async () => {
    const { cron, jobs } = createSharedCron();
    let available = false;
    const plugin = await createStartedPlugin({
      frequency: "15 4 * * *",
      getCron: () => (available ? cron : undefined),
    });
    try {
      await vi.advanceTimersByTimeAsync(0);
      expect(plugin.logger.debug).toHaveBeenCalledWith(
        expect.stringContaining("cron service not yet available at service start"),
      );
      expect(plugin.logger.warn).not.toHaveBeenCalled();

      await vi.advanceTimersByTimeAsync(120_000);
      expect(plugin.logger.warn).toHaveBeenCalledExactlyOnceWith(
        expect.stringContaining("cron service unavailable"),
      );
      expect(cron.list).not.toHaveBeenCalled();
      expect(jobs).toEqual([]);

      available = true;
      await vi.advanceTimersByTimeAsync(60_000);
      expect(cron.list).toHaveBeenCalledOnce();
      expect(jobs).toEqual([
        expect.objectContaining({
          schedule: { kind: "cron", expr: "15 4 * * *" },
          sessionTarget: "isolated",
          wakeMode: "now",
          payload: expect.objectContaining({ kind: "agentTurn" }),
          delivery: { mode: "none" },
        }),
      ]);
      expect(plugin.logger.warn).toHaveBeenCalledOnce();
    } finally {
      await plugin.dispose();
    }
  });

  it("uses disabled live config on recovery and removes only its declared job", async () => {
    const { cron, jobs } = createSharedCron();
    let available = true;
    let enabled = true;
    const plugin = await createStartedPlugin({
      frequency: "15 4 * * *",
      getCron: () => (available ? cron : undefined),
      currentConfig: (startup) =>
        enabled
          ? startup
          : {
              ...startup,
              plugins: {
                entries: { "memory-core": { config: { dreaming: { enabled: false } } } },
              },
            },
    });
    try {
      await vi.advanceTimersByTimeAsync(0);
      expect(jobs).toHaveLength(1);
      const unrelated = {
        ...jobs[0]!,
        id: "operator",
        declarationKey: undefined,
        payload: { kind: "agentTurn" as const, message: "Ordinary reminder" },
      };
      jobs.push(unrelated);

      available = false;
      enabled = false;
      await vi.advanceTimersByTimeAsync(60_000);
      expect(jobs).toHaveLength(2);

      vi.mocked(cron.list).mockRejectedValueOnce(new Error("synthetic cron listing failed"));
      available = true;
      await vi.advanceTimersByTimeAsync(60_000);
      expect(plugin.logger.error).toHaveBeenCalledWith(
        expect.stringContaining("synthetic cron listing failed"),
      );
      expect(jobs).toHaveLength(2);

      await vi.advanceTimersByTimeAsync(60_000);
      expect(jobs).toEqual([unrelated]);
      await vi.advanceTimersByTimeAsync(60_000);
      expect(jobs).toEqual([unrelated]);
    } finally {
      await plugin.dispose();
    }
  });

  it("reports cleanup rejection after the start hook has completed", () =>
    withBlockedCleanup(async (plugin, starting, release) => {
      await starting;
      release();
      await plugin.stop();
      expect(plugin.logger.warn).toHaveBeenCalledWith(
        expect.stringContaining(
          "dreaming startup cleanup failed for agent main: cleanup storage unavailable",
        ),
      );
    }, new Error("cleanup storage unavailable")));

  it("starts promptly, drains admitted cleanup, then fences the retired instance before replacement", async () => {
    const successorFinished = Promise.withResolvers<void>();
    scrub.mockImplementation(async ({ agentId }) => {
      if (agentId === "researcher") {
        successorFinished.resolve();
      }
    });
    await withBlockedCleanup(async (plugin, starting, release) => {
      const result = starting.then(
        () => "started",
        (error: unknown) => error,
      );
      await vi.advanceTimersByTimeAsync(5_000);
      expect(await result).toBe("started");
      const stopped = vi.fn();
      const stopping = Promise.resolve(plugin.stop()).then(stopped);
      await vi.advanceTimersByTimeAsync(0);
      expect(stopped).not.toHaveBeenCalled();
      release();
      await stopping;
      expect(stopped).toHaveBeenCalledOnce();
      expect(scrub).toHaveBeenCalledTimes(1);
      const successor = await createStartedPlugin();
      try {
        await successor.start();
        await successorFinished.promise;
        await successor.stop();
      } finally {
        await successor.dispose();
      }
      // One admitted retired-instance scrub plus the successor's two agents.
      expect(scrub).toHaveBeenCalledTimes(3);
      await vi.advanceTimersByTimeAsync(300_000);
      expect(scrub).toHaveBeenCalledTimes(3);
    });
  });
});
