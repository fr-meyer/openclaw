import type { OpenClawConfig } from "openclaw/plugin-sdk/config-contracts";
import {
  MANAGED_MEMORY_DREAMING_CRON_NAME,
  MANAGED_MEMORY_DREAMING_CRON_TAG,
  MEMORY_DREAMING_SYSTEM_EVENT_TEXT,
} from "openclaw/plugin-sdk/memory-core-host-status";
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
    timezone?: string;
    getCron?: OpenClawPluginServiceContext["getCron"] | null;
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
              timezone: options.timezone,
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
    ...(options.getCron === null ? {} : { getCron: options.getCron ?? (() => undefined) }),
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
  const cron = {
    list: vi.fn<Cron["list"]>(async () => structuredClone(jobs)),
    add: vi.fn<Cron["add"]>(async (input) => {
      jobs.push({
        ...input,
        id: "dreaming",
        schedule: {
          kind: "cron",
          expr: input.schedule.expr,
          ...(input.schedule.tz === undefined ? {} : { tz: input.schedule.tz }),
        },
      });
    }),
    update: vi.fn<Cron["update"]>(async (id, patch) => {
      const job = jobs.find((entry) => entry.id === id);
      if (job) {
        Object.assign(job, patch);
      }
    }),
    remove: vi.fn<Cron["remove"]>(async (id) => {
      const index = jobs.findIndex((entry) => entry.id === id);
      if (index >= 0) {
        jobs.splice(index, 1);
      }
      return { removed: index >= 0 };
    }),
    removeStaleJobFamily: vi.fn(async () => 0),
  } satisfies Cron;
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
      timezone: "America/Los_Angeles",
      getCron: () => cron,
      register: successorModule.registerShortTermPromotionDreaming,
    });
    try {
      await vi.advanceTimersByTimeAsync(0);
      release.resolve();
      await vi.advanceTimersByTimeAsync(0);
      const replacementSchedule = { kind: "cron", expr: "0 4 * * *", tz: "America/Los_Angeles" };
      expect(jobs).toHaveLength(1);
      expect(jobs[0]).toMatchObject({ id: "dreaming", schedule: replacementSchedule });
      expect(cron.add).toHaveBeenCalledOnce();
      expect(cron.update).toHaveBeenCalledExactlyOnceWith(
        "dreaming",
        expect.objectContaining({ schedule: replacementSchedule }),
      );

      await old.stop();
      await vi.advanceTimersByTimeAsync(60_000);
      expect(jobs[0]).toMatchObject({ id: "dreaming", schedule: replacementSchedule });
      expect(cron.update).toHaveBeenCalledOnce();

      await next.stop();
      const listCalls = cron.list.mock.calls.length;
      await vi.advanceTimersByTimeAsync(60_000);
      expect(cron.list).toHaveBeenCalledTimes(listCalls);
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

  it("does not arm cron maintenance without a Gateway cron resolver", async () => {
    const plugin = await createStartedPlugin({ frequency: "0 3 * * *", getCron: null });
    try {
      await vi.advanceTimersByTimeAsync(120_000);
      expect(plugin.logger.debug).not.toHaveBeenCalled();
      expect(plugin.logger.warn).not.toHaveBeenCalled();
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      await plugin.dispose();
    }
  });

  it("drains rejected startup reconciliation on stop without arming the next tick", async () => {
    const { cron, jobs } = createSharedCron();
    const listing = Promise.withResolvers<typeof jobs>();
    cron.list.mockReturnValueOnce(listing.promise);
    const plugin = await createStartedPlugin({ frequency: "0 3 * * *", getCron: () => cron });
    try {
      await vi.advanceTimersByTimeAsync(0);
      expect(cron.list).toHaveBeenCalledOnce();
      let stopped = false;
      const stopping = plugin.stop()?.then(() => {
        stopped = true;
      });
      await vi.advanceTimersByTimeAsync(0);
      expect(stopped).toBe(false);
      listing.reject(new Error("synthetic startup listing failed"));
      await stopping;
      expect(stopped).toBe(true);
      await vi.advanceTimersByTimeAsync(60_000);
      expect(cron.list).toHaveBeenCalledOnce();
      expect(cron.add).not.toHaveBeenCalled();
      expect(jobs).toEqual([]);
      expect(plugin.logger.error).toHaveBeenCalledWith(
        expect.stringContaining(
          "dreaming startup reconciliation failed: synthetic startup listing failed",
        ),
      );
    } finally {
      listing.resolve([]);
      await plugin.dispose();
    }
  });

  it.each([false, true])("keeps first scheduled declaration (legacy=%s)", async (legacy) => {
    const { cron, jobs } = createSharedCron();
    const newer = {
      id: "newer",
      declarationKey: "memory-core:memory-dreaming-promotion",
      name: MANAGED_MEMORY_DREAMING_CRON_NAME,
      description: MANAGED_MEMORY_DREAMING_CRON_TAG,
      enabled: true,
      createdAtMs: 2_000,
      state: { nextRunAtMs: 10_000 },
      schedule: { kind: "cron" as const, expr: "0 2 * * *", tz: "UTC" },
      sessionTarget: "isolated",
      wakeMode: "now",
      payload: {
        kind: "agentTurn",
        message: MEMORY_DREAMING_SYSTEM_EVENT_TEXT,
        lightContext: true,
      },
      delivery: { mode: "none" },
    };
    const older = {
      ...newer,
      id: "older",
      createdAtMs: 1_000,
      state: { nextRunAtMs: 20_000 },
    };
    const operator = {
      ...newer,
      id: "operator",
      declarationKey: "operator:reminder",
      name: "Ordinary reminder",
      description: "Operator reminder",
      payload: { kind: "agentTurn", message: "Ordinary reminder" },
      state: { nextRunAtMs: 5_000 },
    };
    const ambiguous = {
      ...newer,
      id: "ambiguous",
      declarationKey: undefined,
      payload: { kind: "agentTurn", message: "Authored reminder" },
      state: { nextRunAtMs: 30_000 },
    };
    // Cron lists jobs by next run, so the newer managed declaration appears first.
    jobs.push(operator, newer, older, ambiguous);
    if (legacy) {
      jobs.push({
        ...newer,
        id: "legacy",
        declarationKey: undefined,
        state: { nextRunAtMs: 40_000 },
      });
    }
    const before = structuredClone(jobs);
    const operatorBefore = before[0];
    const ambiguousBefore = before[3];
    const plugin = await createStartedPlugin({
      frequency: "0 3 * * *",
      timezone: "America/Los_Angeles",
      getCron: () => cron,
    });
    try {
      await vi.advanceTimersByTimeAsync(0);
      expect(cron.add).not.toHaveBeenCalled();
      expect(cron.removeStaleJobFamily).not.toHaveBeenCalled();
      expect(plugin.logger.error).not.toHaveBeenCalled();
      expect(plugin.logger.warn).toHaveBeenCalledWith(
        expect.stringContaining("cron jobs ambiguous retain historical dreaming tags"),
      );
      if (legacy) {
        expect(cron.update).not.toHaveBeenCalled();
        expect(cron.remove).not.toHaveBeenCalled();
        expect(jobs).toEqual(before);
        expect(plugin.logger.warn).toHaveBeenCalledWith(
          expect.stringContaining("openclaw doctor --fix"),
        );
      } else {
        expect(cron.remove).toHaveBeenCalledExactlyOnceWith("older");
        const schedule = { kind: "cron", expr: "0 3 * * *", tz: "America/Los_Angeles" };
        expect(cron.update).toHaveBeenCalledExactlyOnceWith(
          "newer",
          expect.objectContaining({ schedule }),
        );
        expect(jobs).toEqual([
          operatorBefore,
          expect.objectContaining({
            id: "newer",
            declarationKey: "memory-core:memory-dreaming-promotion",
            schedule,
          }),
          ambiguousBefore,
        ]);
        expect(plugin.logger.warn).toHaveBeenCalledOnce();
      }
    } finally {
      await plugin.dispose();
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
      const legacy = { ...jobs[0]!, id: "legacy", declarationKey: undefined };
      jobs.push(unrelated, legacy);

      available = false;
      enabled = false;
      await vi.advanceTimersByTimeAsync(60_000);
      expect(jobs).toHaveLength(3);

      vi.mocked(cron.list).mockRejectedValueOnce(new Error("synthetic cron listing failed"));
      available = true;
      await vi.advanceTimersByTimeAsync(60_000);
      expect(plugin.logger.error).toHaveBeenCalledWith(
        expect.stringContaining("synthetic cron listing failed"),
      );
      expect(jobs).toHaveLength(3);

      await vi.advanceTimersByTimeAsync(60_000);
      expect(cron.remove).toHaveBeenCalledExactlyOnceWith("dreaming");
      expect(jobs).toEqual([unrelated, legacy]);
      expect(plugin.logger.info).toHaveBeenCalledWith(
        expect.stringContaining("removed 1 managed dreaming cron job(s)."),
      );
      expect(plugin.logger.warn).toHaveBeenCalledWith(
        expect.stringContaining("openclaw doctor --fix"),
      );
      await vi.advanceTimersByTimeAsync(60_000);
      expect(jobs).toEqual([unrelated, legacy]);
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
