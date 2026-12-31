import assert from "node:assert/strict";
import { createRequire } from "node:module";
import path from "node:path";
import { isDeepStrictEqual } from "node:util";
import { expect, it, vi } from "vitest";
import { mutateSubagentRuns } from "../agents/subagents/registry/subagent-registry-persistence.js";
import {
  createSubagentStoreRunFixture,
  loadSubagentRegistryFromSqlite,
} from "../agents/subagents/registry/subagent-registry-state.fixture.test-support.js";
import type { SubagentRunRecord } from "../agents/subagents/registry/subagent-registry.types.js";
import {
  getPluginRuntimeGatewayRequestScope,
  withPluginRuntimeGatewayRequestScope,
} from "../plugins/runtime/gateway-request-scope.js";
import { createPluginRecord } from "../plugins/status.test-helpers.js";
import { openOpenClawStateDatabase } from "../state/openclaw-state-db.js";
import { captureOpenClawStateWorkerContext } from "../state/openclaw-state-worker-context.js";
import {
  continuationController as controllerId,
  continuationPluginId as id,
  continuationRuntimeDigest,
} from "../tasks/managed-task-continuations.js";
import type { ManagedTaskFlowSessionAuthority } from "../tasks/managed-task-flow-host.js";
import type { ManagedFlowNativeKillClaim } from "../tasks/managed-task-flow-kill-claim.worker.js";
import { takeManagedDispatch } from "../tasks/managed-task-flow-launch.js";
import { bindManagedTaskController } from "../tasks/managed-task-flow-service.js";
import { withOpenClawTestState } from "../test-utils/openclaw-test-state.js";
import { createGatewayManagedTaskService } from "./managed-task-service.js";
import { makeClient } from "./server-broadcast.test-helpers.js";

const repo = "fixture/review";
const ownerKey = "agent:main:publisher";
const headSha = "a".repeat(40);
const runId = "durable-review";
const rootDir = path.resolve(import.meta.dirname, "../../scripts/docker/runtime-plugins", id);
const source = path.join(rootDir, "index.mjs");
const runtimePath = path.join(rootDir, "src/runtime.mjs");
type Caller = { sessionKey: string; agentId: string };
type Factory = (caller: Caller) => {
  execute(callId: string, input: Record<string, unknown>): Promise<{ details: unknown }>;
};

function actor(agentId: string, sessionKey: string) {
  const caller = { agentId, sessionKey };
  const abort = new AbortController();
  const client = {
    ...makeClient(agentId, "operator", []).client,
    internal: { agentToolCaller: caller },
    connectionSignal: abort.signal,
  };
  return {
    caller,
    client,
    abort,
    invoke<T>(run: () => T) {
      return withPluginRuntimeGatewayRequestScope({ client, isWebchatConnect: () => false }, run);
    },
  };
}

function controller(acknowledgeLaunch = false) {
  let assigned:
    | {
        actor: ReturnType<typeof actor>;
        proof: NonNullable<ManagedTaskFlowSessionAuthority["report"]>;
      }
    | undefined;
  const scheduleSessionTurn = vi.fn();
  const owner = actor("main", ownerKey);
  const reader = actor("status", "agent:status:main");
  const record = createPluginRecord({ id, source, rootDir, origin: "config" });
  const context = captureOpenClawStateWorkerContext({ path: openOpenClawStateDatabase().path });
  const rows = new Map<string, SubagentRunRecord>();
  const pluginConfig = {
    enabled: true,
    ownerSessionKey: ownerKey,
    statusAgentIds: ["status"],
    expectedRuntimePath: runtimePath,
    expectedRuntimeSha256: continuationRuntimeDigest,
    repositories: {
      [repo]: {
        enabled: true,
        mode: "active",
        workspace: "/fixture/no-worktree",
        baseBranches: ["dev"],
        reviewActor: "mergeguez",
        authorActor: "le-commis",
        reviewWorkerAgentId: "reviewer",
        authorWorkerAgentId: "le-commis",
        maxCycles: 2,
        maxRetries: 2,
        wallTimeMinutes: 120,
      },
    },
  };
  const assertCurrent = () => context.admission.assertCurrent();
  const service = createGatewayManagedTaskService((candidate) =>
    candidate === record
      ? {
          context,
          config: { plugins: { entries: { [id]: { enabled: true, config: pluginConfig } } } },
          assertCurrent,
          bindSessionAuthority({ sessionKey }, kind) {
            const client = getPluginRuntimeGatewayRequestScope()?.client;
            if (
              assigned &&
              client === assigned.actor.client &&
              sessionKey === ownerKey &&
              kind === "flow"
            ) {
              const issued = assigned;
              return {
                access: "report",
                report: issued.proof,
                controllerId,
                ownerKey,
                legacyOwnerObservation: false,
                assertCurrent() {
                  issued.actor.abort.signal.throwIfAborted();
                  if (assigned !== issued) {
                    throw new Error("Assignment superseded");
                  }
                },
                assertOwnerSelection() {
                  throw new Error("No owner selection");
                },
              };
            }
            const controls = client === owner.client;
            if (!client || (!controls && (client !== reader.client || kind !== "flow"))) {
              throw new Error("Missing caller grant");
            }
            const signal = client.connectionSignal;
            assert(signal);
            return {
              ownerKey: sessionKey,
              controllerId,
              access: controls ? "control" : "read",
              legacyOwnerObservation: false,
              assertCurrent: () => signal.throwIfAborted(),
              assertOwnerSelection: (keys) => assert.deepEqual(keys, [ownerKey]),
            };
          },
        }
      : undefined,
  );
  let acknowledgeStop = false;
  const cancel = vi.fn(async (claim: ManagedFlowNativeKillClaim, guard: () => void) => {
    guard();
    if (!acknowledgeStop) {
      return { cancelled: false };
    }
    const current = rows.get(claim.runId);
    assert(current);
    const stopped = { ...current, killIntent: { requestedAt: 112, reason: "killed" } };
    await mutateSubagentRuns(
      [claim.runId],
      () => ({
        value: true,
        managedFlow: { kind: "cancel" as const, claim },
        postimages: new Map([[claim.runId, stopped]]),
      }),
      { context, runs: rows, assertCurrent: guard },
    );
    return { cancelled: true };
  });
  const tasks = bindManagedTaskController(
    {
      admit(candidate) {
        const grant = service.admit(candidate);
        return grant && { ...grant, cancel };
      },
    },
    record,
    assertCurrent,
  );
  assert(tasks);
  const tools: Factory[] = [];
  const services: Array<{ id: string; start: () => Promise<void> }> = [];
  const route = vi.fn();
  let concurrent: unknown;
  const launch = vi.fn(async (params: { sessionKey: string; managedFlowLaunch: object }) => {
    const dispatch = takeManagedDispatch(params, id);
    assert(dispatch);
    const row = createSubagentStoreRunFixture({
      runId,
      taskRunId: runId,
      childSessionKey: params.sessionKey,
      generation: 7,
      controllerSessionKey: ownerKey,
      requesterSessionKey: ownerKey,
      label: "plugin:" + id,
      expectsCompletionMessage: false,
      completion: { required: false },
      delivery: { status: "not_required" },
      execution: { status: "running", startedByPluginId: id, startedAt: 110 },
    });
    await mutateSubagentRuns(
      [runId],
      () => ({
        value: true,
        managedFlow: { kind: "launch" as const, claim: dispatch.claim, runId },
        postimages: new Map([[runId, row]]),
      }),
      { context, runs: rows, assertCurrent: dispatch.assertCurrent.bind(dispatch) },
    );
    concurrent = await invoke(owner, { action: "continue", flowId: dispatch.claim.flowId });
    if (acknowledgeLaunch) {
      return { runId, sessionKey: params.sessionKey };
    }
    throw new Error("Acknowledgement lost after native registration");
  });
  const runtime = createRequire(import.meta.url)(runtimePath) as {
    registerMergeguezPrLifecycle: (api: unknown) => void;
  };
  runtime.registerMergeguezPrLifecycle({
    source,
    runtimeSource: source,
    rootDir,
    pluginConfig,
    logger: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
    agent: { events: { registerAgentEventSubscription: vi.fn() } },
    runtime: { tasks, subagent: { run: launch } },
    testReadWorkspaceHead: async () => headSha,
    session: { workflow: { scheduleSessionTurn, unscheduleSessionTurnsByTag: vi.fn() } },
    registerTool: (factory: Factory) => tools.push(factory),
    registerService: (entry: (typeof services)[number]) => services.push(entry),
    registerHttpRoute: route,
  });
  expect(route).not.toHaveBeenCalled();
  expect(services.map((s) => s.id)).toEqual(["mergeguez-pr-lifecycle-recovery"]);
  const serviceEntry = services[0];
  assert(serviceEntry);
  function invoke(as: ReturnType<typeof actor>, input: Record<string, unknown>) {
    return as.invoke(async () => {
      const factory = tools[0];
      assert(factory);
      return (await factory(as.caller).execute("fixture", input)).details;
    });
  }
  return {
    tasks,
    owner,
    reader,
    invoke,
    cancel,
    launch,
    acknowledge: () => {
      acknowledgeStop = true;
    },
    recover: () => owner.invoke(() => serviceEntry.start()),
    concurrent: () => concurrent,
    scheduleSessionTurn,
    assign(next: NonNullable<typeof assigned>) {
      assigned = next;
    },
  };
}

it("keeps the registered publisher root through a lost launch reply and an unconfirmed stop with intake closed", async () => {
  await withOpenClawTestState(
    { label: "publisher-reconciliation", layout: "state-only" },
    async () => {
      const f = controller();
      const { tasks, owner, reader, invoke } = f;
      const binding = () => tasks.managedFlows.bindSession({ sessionKey: ownerKey });
      const request = {
        action: "admit",
        repo,
        prNumber: 42,
        baseRef: "dev",
        baseSha: "b".repeat(40),
        headSha,
      };
      const flows = owner.invoke(binding);
      const readerFlows = reader.invoke(binding);
      try {
        await invoke(owner, request);
        const [created] = await flows.list();
        assert(created);
        const { flowId } = created;
        const start = { action: "continue", flowId };
        await expect(invoke(owner, start)).resolves.toMatchObject({
          flow: { blocker: "worker_launch_outcome_unknown" },
        });
        expect(f.concurrent()).toMatchObject({ ok: true, flow: { flowId } });
        const native = loadSubagentRegistryFromSqlite().get(runId);
        assert(native);
        const worker = {
          sessionKey: native.childSessionKey,
          runId,
          taskId: runId,
          nativeGeneration: 7,
        };
        const held = await flows.get(flowId);
        assert(held);
        expect(held.stateJson).toMatchObject({
          activeWorker: worker,
          launchOutcome: {
            status: "unknown",
            failure: "Acknowledgement lost after native registration",
          },
        });
        await expect(invoke(reader, { action: "status", flowId })).resolves.toMatchObject({
          flowId,
          activeWorker: { runId },
        });
        await expect(invoke(reader, start)).rejects.toThrow(/requires_owner_session/);
        await expect(
          readerFlows.setWaiting({ flowId, expectedRevision: held.revision }),
        ).rejects.toThrow(/read-only/);
        const reviewer = actor("reviewer", native.childSessionKey);
        await expect(
          invoke(reviewer, { action: "report", flowId, kind: "review", outcome: "waiting_review" }),
        ).rejects.toThrow(/Missing caller grant/);
        const pending = reader.invoke(() => readerFlows.get(flowId));
        reader.abort.abort(new Error("Status client retired"));
        await expect(pending).rejects.toThrow(/Status client retired/);
        await f.recover();
        await invoke(owner, start);
        expect(await flows.get(flowId)).toEqual(held);
        await invoke(owner, { ...request, baseRef: "forbidden", headSha: "c".repeat(40) });
        const blocked = await flows.get(flowId);
        assert(blocked);
        expect(blocked.stateJson).toMatchObject({ activeWorker: null, orphanedWorker: worker });
        await f.recover();
        expect(f.cancel).toHaveBeenCalledTimes(1);
        expect(f.cancel.mock.calls[0]?.[0]).toEqual({
          ownerKey,
          controllerId,
          flowId,
          revision: blocked.revision,
          taskId: runId,
          runId,
          generation: 7,
          childSessionKey: native.childSessionKey,
        });
        expect(loadSubagentRegistryFromSqlite().get(runId)?.killIntent).toBeUndefined();
        expect(await flows.get(flowId)).toEqual(blocked);
        f.acknowledge();
        await expect(invoke(owner, { action: "recover", flowId })).resolves.toMatchObject({
          recovery: "blocked_orphan_reconciled",
        });
        expect(f.cancel).toHaveBeenCalledTimes(2);
        expect(loadSubagentRegistryFromSqlite().get(runId)?.killIntent?.reason).toBe("killed");
        expect(await flows.get(flowId)).toMatchObject({
          revision: blocked.revision + 1,
          stateJson: {
            orphanedWorker: null,
            lastGhostCleanup: { runId, reason: "orphan_task_cancelled" },
          },
        });
        expect(f.launch).toHaveBeenCalledTimes(1);
      } finally {
        await readerFlows.close();
        await flows.close();
      }
    },
  );
});

it("checks a scoped reviewer report through the shipped publisher with an isolated scheduler", async () => {
  await withOpenClawTestState({ label: "publisher-report", layout: "state-only" }, async () => {
    const f = controller(true);
    const { tasks, owner, invoke } = f;
    const flows = owner.invoke(() => tasks.managedFlows.bindSession({ sessionKey: ownerKey }));
    try {
      await invoke(owner, {
        action: "admit",
        repo,
        prNumber: 42,
        baseRef: "dev",
        baseSha: "b".repeat(40),
        headSha,
      });
      const [created] = await flows.list();
      assert(created);
      const { flowId } = created;
      await invoke(owner, { action: "continue", flowId });
      const held = await flows.get(flowId);
      assert(held);
      const native = loadSubagentRegistryFromSqlite().get(runId);
      assert(native);
      const sessionKey = native.childSessionKey;
      const state = held.stateJson;
      assert(
        state &&
          typeof state === "object" &&
          !Array.isArray(state) &&
          typeof state.cycle === "number",
      );
      expect(held).toMatchObject({
        status: "running",
        stateJson: { activeWorker: { sessionKey, runId, nativeGeneration: 7 } },
      });
      const reviewer = actor("reviewer", sessionKey);
      const report = {
        action: "report",
        flowId,
        kind: "review",
        outcome: "waiting_review",
        cycle: state.cycle,
        headSha,
        claimRef: "synthetic-proof",
      };
      // Model the authenticated owner using an independently fixed report and original flow.
      // The transition must match completely, including all nested controller state.
      const { applyWorkerReport } = createRequire(import.meta.url)(
        path.join(rootDir, "src/controller.mjs"),
      ) as {
        applyWorkerReport(
          this: void,
          s: unknown,
          r: unknown,
          k: string,
          now: number,
        ): { state: { phase: string; wait: unknown }; effect: string };
      };
      f.assign({
        actor: reviewer,
        proof: {
          flowId,
          expectedRevision: held.revision,
          worker: { runId, childSessionKey: sessionKey, taskId: runId, generation: 7 },
          accepts(input) {
            if (typeof input.updatedAt !== "number" || !Number.isSafeInteger(input.updatedAt)) {
              return false;
            }
            const expected = applyWorkerReport(state, report, sessionKey, input.updatedAt);
            return (
              expected.effect === "wait" &&
              isDeepStrictEqual(input, {
                ownerKey,
                controllerId,
                flowId,
                expectedRevision: held.revision,
                mutation: "setWaiting",
                currentStep: expected.state.phase,
                stateJson: expected.state,
                waitJson: expected.state.wait,
                updatedAt: input.updatedAt,
              })
            );
          },
        },
      });
      await expect(invoke(actor("reviewer", sessionKey), report)).rejects.toThrow(
        /Missing caller grant/,
      );
      await expect(invoke(reviewer, { ...report, cycle: report.cycle + 1 })).rejects.toThrow(
        /cycle is stale/,
      );
      await expect(invoke(reviewer, { ...report, headSha: "f".repeat(40) })).rejects.toThrow(
        /current exact head/,
      );
      await expect(invoke(reviewer, { ...report, claimRef: "wrong" })).rejects.toThrow(
        /authenticated transition/,
      );
      expect(await flows.get(flowId)).toEqual(held);
      f.scheduleSessionTurn.mockClear();
      await expect(invoke(reviewer, report)).resolves.toMatchObject({
        ok: true,
        transition: "review_in_progress",
      });
      expect(await flows.get(flowId)).toMatchObject({
        status: "waiting",
        revision: held.revision + 1,
        stateJson: {
          activeWorker: null,
          orphanedWorker: { runId },
          wait: { claimRef: report.claimRef },
        },
      });
      await expect(invoke(reviewer, report)).rejects.toThrow(/flow_not_found/);
      expect(f.scheduleSessionTurn).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({ sessionKey: ownerKey }),
      );
      expect(f.launch).toHaveBeenCalledOnce();
      expect(f.cancel).not.toHaveBeenCalled();
    } finally {
      await flows.close();
    }
  });
});
