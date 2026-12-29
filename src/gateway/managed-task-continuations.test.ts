import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { GatewayScheduler } from "../infra/gateway-scheduler.js";
import { createCorePluginStateKeyedStoreV2 } from "../plugin-state/plugin-state-store.js";
import type { PluginRecord } from "../plugins/registry-types.js";
import {
  closeOpenClawStateDatabaseAsync,
  openOpenClawStateDatabase,
} from "../state/openclaw-state-db.js";
import { captureOpenClawStateWorkerContext } from "../state/openclaw-state-worker-context.js";
import {
  continuationController,
  continuationMessage,
  continuationPluginId,
  continuationRuntimeDigest,
  continuationTag,
} from "../tasks/managed-task-continuations.js";
import type { ManagedTaskService } from "../tasks/managed-task-flow-service.js";
import { createManagedTaskFlowExecute } from "../tasks/managed-task-flow-transport.js";
import { createGatewayManagedTaskContinuations } from "./managed-task-continuations.js";
import type { OperatorAdmissionContext } from "./operator-admission.js";
import type { RestartRecoveryOperatorSource } from "./operator-run-recovery-source.codec.js";

const ports = vi.hoisted(() => ({
  code: vi.fn(() => "verified-fixture"),
  restore: vi.fn(),
  capture: vi.fn(),
  enqueue: vi.fn(),
}));
// mock-isolation: Use a fixture digest without consulting the process-wide plugin instance registry.
vi.mock("../plugins/plugin-instance-scope.js", () => ({
  getPluginInstanceSourceDigest: ports.code,
}));
// mock-isolation: The test supplies its own operator and must not restore live operator authority.
vi.mock("./operator-run-recovery.js", () => ({
  restoreScheduledAutomationOperator: ports.restore,
}));
// mock-isolation: Resolve the target from the fixture without consulting configured agents or sessions.
vi.mock("../auto-reply/reply/session-event-target.js", () => ({
  captureSessionEventTargetForHost: ports.capture,
}));
// mock-isolation: Record accepted wakes without delivering turns to an actual session.
vi.mock("../auto-reply/reply/session-event-handoff.js", () => ({
  enqueueSessionEventForHost: ports.enqueue,
}));

const ownerKey = "agent:main:owner";
const agentId = "main";
const controllerId = continuationController;
let tempDir: string;
let flowId: string;
const shutdown = new Set<() => Promise<void>>();
function ledger() {
  const db = openOpenClawStateDatabase();
  const context = captureOpenClawStateWorkerContext({ path: db.path });
  const assertCurrent = () => context.admission.assertCurrent();
  return { execute: createManagedTaskFlowExecute(context), assertCurrent };
}
beforeEach(async () => {
  tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "managed-continuation-"));
  vi.stubEnv("OPENCLAW_STATE_DIR", tempDir);
  vi.clearAllMocks();
  ports.code.mockReturnValue("verified-fixture");
  ports.restore.mockResolvedValue({ authority: {}, release: vi.fn() });
  ports.capture.mockResolvedValue({
    agentId,
    sessionKey: ownerKey,
    storePath: "/fixture",
    sessionId: "s1",
    generation: "g",
  });
  ports.enqueue.mockReturnValue({
    accepted: Promise.resolve({ ok: true }),
    settled: Promise.resolve({ status: "completed" }),
  });
  const host = ledger();
  const flow = await host.execute(
    {
      type: "tasks.managedFlows.create",
      input: { controllerId, ownerKey, status: "running", goal: "offline continuation" },
    },
    host,
  );
  flowId = flow.flowId;
});
afterEach(async () => {
  for (const stop of shutdown) {
    await stop();
  }
  shutdown.clear();
  await closeOpenClawStateDatabaseAsync();
  vi.unstubAllEnvs();
  await fs.rm(tempDir, { recursive: true, force: true, maxRetries: 4, retryDelay: 50 });
});
function request(revision = 0) {
  const wake = { action: "continue" as const, flowId, expectedRevision: revision };
  return {
    sessionKey: ownerKey,
    agentId,
    message: continuationMessage(wake),
    delayMs: 1000,
    deleteAfterRun: true,
    deliveryMode: "none" as const,
    name: "Mergeguez PR lifecycle continue " + flowId,
    tag: continuationTag(flowId),
  };
}
function fixture() {
  const host = ledger();
  let now = 10000;
  let run: (() => void | Promise<void>) | undefined;
  const scheduler = new GatewayScheduler({
    clock: {
      now: () => now,
      monotonicNow: () => now,
      arm: (next) => {
        run = next;
        return () => {
          if (run === next) {
            run = undefined;
          }
        };
      },
    },
  });
  const reportFailure = vi.fn();
  const assertCurrent = vi.fn(host.assertCurrent);
  const record = {
    origin: "config",
    id: continuationPluginId,
    packageVersion: "0.1.1",
    packageName: "@fr-meyer/openclaw-mergeguez-pr-lifecycle",
    enabled: true,
    status: "loaded",
  } as PluginRecord;
  const tasks: ManagedTaskService = {
    admit: (candidate) =>
      candidate === record
        ? {
            ...host,
            bindSessionAuthority: () => ({
              access: "control",
              controllerId,
              ownerKey,
              legacyOwnerObservation: false,
              assertOwnerSelection: vi.fn(),
              assertCurrent,
            }),
            cancel: vi.fn(),
          }
        : undefined,
  };
  const service = createGatewayManagedTaskContinuations({
    scheduler,
    reportFailure,
    verifyPackage: (candidate) =>
      candidate === record
        ? {
            sourceDigest: "verified-fixture",
            runtimeSha256: continuationRuntimeDigest,
            assertCurrent,
            owner: () => ({
              source: {
                version: 1,
                agentId,
                sessionKey: ownerKey,
                sourceRunId: "fixture",
                snapshot: {},
              } as RestartRecoveryOperatorSource,
              context: {} as OperatorAdmissionContext,
              assertCurrent,
            }),
          }
        : undefined,
  });
  expect(service.bind({ ...record, origin: "bundled" }, tasks, assertCurrent)).toBeUndefined();
  const bound = service.bind(record, tasks, assertCurrent);
  if (!bound) {
    throw new Error("Missing binding");
  }
  shutdown.add(() => service.stop());
  return {
    ...bound,
    ...service,
    record,
    scheduler,
    host,
    reportFailure,
    async advance(by = 1000) {
      now += by;
      const trigger = run;
      run = undefined;
      await trigger?.();
    },
  };
}
it("persists the owner's wake, reloads it after reopening SQLite and never submits an accepted input twice", async () => {
  const first = fixture();
  await first.start();
  const receipt = await first.schedule(request());
  expect(receipt?.id).toMatch(/^plugin-event:[0-9a-f]{64}$/u);
  expect(await first.clear({ sessionKey: ownerKey, tag: continuationTag(flowId) })).toEqual({
    removed: 0,
    failed: 0,
  });
  expect(await first.schedule(request())).toEqual(receipt);
  expect(first.scheduler.nextWakeAtMs).toBe(11000);
  await first.stop();
  await closeOpenClawStateDatabaseAsync();
  const next = fixture();
  await next.start();
  expect(next.scheduler.nextWakeAtMs).toBe(11000);
  await next.advance();
  expect(next.reportFailure).toHaveBeenCalledTimes(0);
  expect(ports.enqueue).toHaveBeenCalledExactlyOnceWith(
    request().message,
    expect.objectContaining({
      agentId,
      sessionKey: ownerKey,
      source: "plugin",
      deliver: false,
      sourceTurnId: receipt?.id,
      expectedTarget: expect.objectContaining({ sessionId: "s1" }),
    }),
  );
  expect(ports.restore).toHaveBeenCalledWith(
    expect.objectContaining({ requiredStartScope: "operator.write" }),
  );
  expect(ports.capture).toHaveBeenCalledWith(
    agentId,
    ownerKey,
    expect.objectContaining({
      producerPolicy: { toolsAllow: ["mergeguez_pr_lifecycle"] },
    }),
  );
  await next.stop();
  await closeOpenClawStateDatabaseAsync();
  const last = fixture();
  await last.start();
  expect(await last.schedule(request())).toEqual(receipt);
  expect(last.scheduler.nextWakeAtMs).toBeNull();
  expect(ports.enqueue).toHaveBeenCalledTimes(1);
});
it("refuses arbitrary messages, notification escalation, stale revisions and mismatched owners before dispatch", async () => {
  const f = fixture();
  await f.start();
  await expect(
    f.schedule({ ...request(), message: request().message + " extra" }),
  ).rejects.toThrow();
  await expect(f.schedule({ ...request(), deliveryMode: "announce" })).rejects.toThrow();
  await expect(f.schedule({ ...request(), sessionKey: "agent:main:other" })).rejects.toThrow();
  await expect(f.schedule(request(1))).rejects.toThrow(/stale/iu);
  expect(await f.schedule({ ...request(), tag: "unrelated" })).toBeUndefined();
  await f.schedule(request());
  await f.host.execute(
    {
      type: "tasks.managedFlows.mutate",
      input: {
        controllerId,
        ownerKey,
        flowId,
        expectedRevision: 0,
        mutation: "resume",
        status: "running",
      },
    },
    f.host,
  );
  await f.advance();
  expect(ports.enqueue).toHaveBeenCalledTimes(0);
  await f.schedule(request(1));
  ports.capture.mockResolvedValue({
    agentId,
    sessionKey: ownerKey,
    storePath: "/fixture",
    sessionId: "replacement",
  });
  await f.advance();
  expect(f.reportFailure).toHaveBeenCalledTimes(1);
  expect(ports.enqueue).toHaveBeenCalledTimes(0);
});
it("refuses an unverified or retired plugin and a refused queue never claims delivery", async () => {
  const f = fixture();
  ports.code.mockReturnValue("wrong");
  await expect(f.start()).rejects.toThrow(/no longer current/u);
  ports.code.mockReturnValue("verified-fixture");
  await f.start();
  ports.enqueue.mockReturnValue({
    accepted: Promise.resolve({ ok: false, error: "declined" }),
    settled: Promise.resolve({ status: "failed" }),
  });
  await f.schedule(request());
  await f.advance();
  expect(f.reportFailure).toHaveBeenCalledTimes(1);
  await expect(f.schedule(request())).rejects.toThrow(/reconciliation/u);
  f.record.enabled = false;
  await expect(f.schedule(request())).rejects.toThrow(/no longer current/u);
  expect(ports.enqueue).toHaveBeenCalledTimes(1);
});

it("keeps the original recovery deadline across restarts and rejects a changed action and revoked owner", async () => {
  const f = fixture();
  await f.start();
  const recovery = {
    ...request(),
    delayMs: 300_000,
    message: continuationMessage({ action: "recover", flowId, expectedRevision: 0 }),
    name: "Mergeguez PR lifecycle recover " + flowId,
  };
  await expect(f.schedule({ ...recovery, delayMs: 1 })).rejects.toThrow();
  const scheduled = await f.schedule(recovery);
  expect(f.scheduler.nextWakeAtMs).toBe(310000);
  await f.stop();
  const restarted = fixture();
  await restarted.start();
  expect(await restarted.schedule(recovery)).toEqual(scheduled);
  expect(restarted.scheduler.nextWakeAtMs).toBe(310000);
  await expect(restarted.schedule(request())).rejects.toThrow(/identity conflict/u);
  ports.restore.mockRejectedValueOnce(new Error("owner revoked"));
  await restarted.advance(300_000);
  expect(restarted.reportFailure).toHaveBeenCalledTimes(1);
  expect(ports.enqueue).toHaveBeenCalledTimes(0);
});

it.each(["completed", "refused", "interrupted"] as const)(
  "retains the %s receipt until its flow advances and clears it on completion",
  async (outcome) => {
    const f = fixture();
    await f.start();
    const receipts = createCorePluginStateKeyedStoreV2<{ id: string; status: string }>(
      {
        ownerId: "core:managed-task-continuations",
        namespace: "owner-turns-v1",
        maxEntries: 4096,
        overflowPolicy: "reject-new",
      },
      f.host,
    );
    ports.enqueue.mockReturnValueOnce({
      accepted: Promise.resolve({ ok: outcome !== "refused" }),
      settled: Promise.resolve({ status: outcome === "completed" ? "completed" : "failed" }),
    });
    const receipt = await f.schedule(request());
    await f.advance();
    const rows = await receipts.entries();
    expect(rows).toHaveLength(1);
    expect(rows[0]?.value).toMatchObject({
      id: receipt?.id,
      status: outcome === "completed" ? "accepted" : "failed",
    });
    expect(rows[0]?.expiresAt).toBeUndefined();
    const clear = () => f.clear({ sessionKey: ownerKey, tag: continuationTag(flowId) });
    expect(await clear()).toEqual({ removed: 0, failed: 0 });
    if (outcome === "completed") {
      expect(await f.schedule(request())).toEqual(receipt);
    } else {
      await expect(f.schedule(request())).rejects.toThrow(/reconciliation/u);
    }
    expect(f.scheduler.nextWakeAtMs).toBeNull();
    const flow = { controllerId, ownerKey, flowId };
    const advance = await f.host.execute(
      {
        type: "tasks.managedFlows.mutate",
        input: { ...flow, expectedRevision: 0, mutation: "resume", status: "running" },
      },
      f.host,
    );
    expect(advance).toMatchObject({ applied: true, flow: { revision: 1 } });
    const replacement = await f.schedule(request(1));
    expect(replacement?.id).toBeDefined();
    expect(replacement?.id === receipt?.id).toBe(false);
    expect(await receipts.entries()).toHaveLength(1);
    const finish = await f.host.execute(
      {
        type: "tasks.managedFlows.mutate",
        input: { ...flow, expectedRevision: 1, mutation: "finish" },
      },
      f.host,
    );
    expect(finish).toMatchObject({ applied: true, flow: { status: "succeeded" } });
    expect(await clear()).toEqual({ removed: 1, failed: 0 });
    expect(await receipts.entries()).toHaveLength(0);
    await f.advance();
    expect(ports.enqueue).toHaveBeenCalledTimes(1);
  },
);

it("requires reconciliation after losing the acknowledgement of a submitted wake", async () => {
  const first = fixture();
  await first.start();
  const receipt = await first.schedule(request());
  ports.enqueue.mockImplementationOnce(() => {
    // Simulate withdrawal of the old registry after enqueue and before recording acceptance.
    first.record.enabled = false;
    return {
      accepted: Promise.resolve({ ok: true }),
      settled: Promise.resolve({ status: "completed" }),
    };
  });
  await first.advance();
  expect(ports.enqueue).toHaveBeenCalledTimes(1);
  expect(first.reportFailure).toHaveBeenCalledTimes(1);
  await first.stop();
  await closeOpenClawStateDatabaseAsync();
  const next = fixture();
  await next.start();
  await next.advance();
  expect(ports.enqueue.mock.calls.map((call) => call[1].sourceTurnId)).toEqual([receipt?.id]);
  expect(next.scheduler.nextWakeAtMs).toBeNull();
  expect(next.reportFailure).toHaveBeenCalledTimes(1);
  expect(await next.clear({ sessionKey: ownerKey, tag: continuationTag(flowId) })).toEqual({
    removed: 0,
    failed: 0,
  });
  await expect(next.schedule(request())).rejects.toThrow(/reconciliation/u);
});

it("lets only one scheduler enqueue when two timers see the same wake", async () => {
  const first = fixture();
  await first.start();
  const receipt = await first.schedule(request());
  const second = fixture();
  await second.start();
  expect(second.scheduler.nextWakeAtMs).toBe(11000);
  const entered = Promise.withResolvers<void>();
  const accepted = Promise.withResolvers<{ ok: true }>();
  ports.enqueue.mockImplementationOnce(() => {
    entered.resolve();
    return { accepted: accepted.promise, settled: Promise.resolve({ status: "completed" }) };
  });
  const delivery = first.advance();
  try {
    await Promise.race([
      entered.promise,
      delivery.then(() => {
        throw new Error("Delivery finished without entering the queue");
      }),
    ]);
    await second.advance();
  } finally {
    accepted.resolve({ ok: true });
    await delivery;
  }
  expect(ports.enqueue.mock.calls.map((call) => call[1].sourceTurnId)).toEqual([receipt?.id]);
  expect(await second.schedule(request())).toEqual(receipt);
  expect(first.reportFailure).toHaveBeenCalledTimes(0);
  expect(second.reportFailure).toHaveBeenCalledTimes(0);
});

function beforeWakeRead(f: ReturnType<typeof fixture>, at: number, pause: () => Promise<void>) {
  const execute = f.host.execute;
  let reads = 0;
  f.host.execute = async (command, authority) => {
    if (command.type === "tasks.managedFlows.get" && ++reads === at) {
      await pause();
    }
    return execute(command, authority);
  };
}

it("claims a wake only once when both schedulers have observed it pending", async () => {
  const first = fixture();
  await first.start();
  const receipt = await first.schedule(request());
  const second = fixture();
  await second.start();
  const ready = Promise.withResolvers<void>();
  let arrivals = 0;
  for (const f of [first, second]) {
    beforeWakeRead(f, 2, async () => {
      if (++arrivals === 2) {
        ready.resolve();
      }
      await ready.promise;
    });
  }
  await Promise.all([first.advance(), second.advance()]);
  expect(arrivals).toBe(2);
  expect(ports.enqueue.mock.calls.map((call) => call[1].sourceTurnId)).toEqual([receipt?.id]);
  expect(first.reportFailure).toHaveBeenCalledTimes(0);
  expect(second.reportFailure).toHaveBeenCalledTimes(0);
});

it.each([2, 3])("clears a wake that became stale on pre-handoff read %i", async (read) => {
  const f = fixture();
  await f.start();
  await f.schedule(request());
  let advanced = false;
  beforeWakeRead(f, read, async () => {
    const result = await f.host.execute(
      {
        type: "tasks.managedFlows.mutate",
        input: {
          controllerId,
          ownerKey,
          flowId,
          expectedRevision: 0,
          mutation: "resume",
          status: "running",
        },
      },
      f.host,
    );
    advanced = result.applied;
  });
  await f.advance();
  expect(advanced).toBe(true);
  expect(f.reportFailure).toHaveBeenCalledTimes(0);
  expect(ports.enqueue).toHaveBeenCalledTimes(0);
  const receipts = createCorePluginStateKeyedStoreV2<{ id: string }>(
    {
      ownerId: "core:managed-task-continuations",
      namespace: "owner-turns-v1",
      maxEntries: 4096,
      overflowPolicy: "reject-new",
    },
    f.host,
  );
  expect(await receipts.entries()).toEqual([]);
  expect((await f.schedule(request(1)))?.id).toBeDefined();
});
