import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { mutateSubagentRuns } from "../agents/subagents/registry/subagent-registry-persistence.js";
import {
  createSubagentStoreRunFixture,
  loadSubagentRegistryFromSqlite,
} from "../agents/subagents/registry/subagent-registry-state.fixture.test-support.js";
import type { SubagentRunRecord } from "../agents/subagents/registry/subagent-registry.types.js";
import {
  captureManagedWebhookRun,
  matchesManagedAssignment,
  matchesManagedKillTarget,
  matchesManagedRunReceipt,
  selectManagedNativeTask,
  selectManagedRegistration,
} from "../config/sessions/managed-task-run-custody.js";
import type { PluginRecord } from "../plugins/registry-types.js";
import {
  closeOpenClawStateDatabaseAsync,
  openOpenClawStateDatabase,
} from "../state/openclaw-state-db.js";
import { captureOpenClawStateWorkerContext } from "../state/openclaw-state-worker-context.js";
import type { ManagedTaskJson } from "./managed-task-flow-contract.js";
import type { ManagedFlowNativeKillClaim } from "./managed-task-flow-kill-claim.worker.js";
import { takeManagedDispatch } from "./managed-task-flow-launch.js";
import { bindManagedTaskController } from "./managed-task-flow-service.js";
import { createManagedTaskFlowExecute } from "./managed-task-flow-transport.js";

let dir: string;
beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), "managed-dispatch-"));
  vi.stubEnv("OPENCLAW_STATE_DIR", dir);
});
afterEach(async () => {
  await closeOpenClawStateDatabaseAsync();
  vi.unstubAllEnvs();
  await fs.rm(dir, { recursive: true, force: true, maxRetries: 5 });
});
const ownerKey = "agent:main:publisher";
const childSessionKey = "agent:main:subagent:review";
const pluginId = "publisher";
const controllerId = pluginId + "/v1";
const runId = "review-1";
const record = { id: pluginId } as PluginRecord;
const initial = {
  activeWorker: { sessionKey: childSessionKey },
  launchOutcome: { status: "unknown", sessionKey: childSessionKey },
};
function open() {
  const db = openOpenClawStateDatabase();
  const context = captureOpenClawStateWorkerContext({ path: db.path });
  const assertCurrent = () => context.admission.assertCurrent();
  const rows = new Map<string, SubagentRunRecord>();
  const cancel = async (claim: ManagedFlowNativeKillClaim, assertOwner: () => void) => {
    const original = rows.get(runId);
    if (!original) {
      throw new Error("Lost native row");
    }
    const stopped = { ...original, killIntent: { requestedAt: 112, reason: "killed" } };
    await mutateSubagentRuns(
      [runId],
      () => ({
        value: true,
        managedFlow: { kind: "cancel" as const, claim },
        postimages: new Map([[runId, stopped]]),
      }),
      { context, runs: rows, assertCurrent: assertOwner },
    );
    return { cancelled: true };
  };
  const bound = bindManagedTaskController(
    {
      admit: () => ({
        assertCurrent,
        execute: createManagedTaskFlowExecute(context),
        cancel,
        bindSessionAuthority: () => ({
          ownerKey,
          controllerId,
          assertCurrent,
          access: "control",
          legacyOwnerObservation: false,
          assertOwnerSelection(keys) {
            if (keys.some((key) => key !== ownerKey)) {
              throw new Error("foreign session");
            }
          },
        }),
      }),
    },
    record,
    assertCurrent,
  );
  if (!bound) {
    throw new Error("Expected private task bridge");
  }
  return {
    flows: bound.managedFlows.bindSession({ sessionKey: ownerKey }),
    runs: bound.runs.bindSession({ sessionKey: ownerKey }),
    rows,
    context,
    db,
    cancel,
  };
}

async function registerWorker(state: ManagedTaskJson = initial) {
  const { flows, runs, rows, context, db } = open();
  const created = await flows.createManaged({ controllerId, goal: "review" });
  const capacitySnapshot = await flows.capacitySnapshot({ ownerSessionKeys: [ownerKey] });
  const { flowId } = created;
  const reserved = await flows.reserve({
    flowId,
    expectedRevision: 0,
    status: "running",
    capacitySnapshot,
    stateJson: state,
  });
  expect(reserved.applied).toBe(true);
  const other = open();
  const firstToken = await other.flows.captureNativeLaunch({
    flowId,
    expectedRevision: 1,
    childSessionKey,
  });
  await other.flows.close();
  await other.runs.close();
  const expired = { sessionKey: childSessionKey, managedFlowLaunch: firstToken };
  expect(() => takeManagedDispatch(expired, pluginId)).toThrow(/closed/);
  const wrong = {
    sessionKey: childSessionKey,
    managedFlowLaunch: await flows.captureNativeLaunch({
      flowId,
      expectedRevision: 1,
      childSessionKey,
    }),
  };
  expect(() => takeManagedDispatch(wrong, "other")).toThrow(/does not belong/);
  const params = {
    sessionKey: childSessionKey,
    managedFlowLaunch: await flows.captureNativeLaunch({
      flowId,
      expectedRevision: 1,
      childSessionKey,
    }),
  };
  expect(() => takeManagedDispatch(structuredClone(params), pluginId)).toThrow(/absent/);
  const dispatch = takeManagedDispatch(params, pluginId);
  if (!dispatch) {
    throw new Error("Expected managed worker");
  }
  expect(() => takeManagedDispatch(params, pluginId)).toThrow(/consumed/);
  const row = createSubagentStoreRunFixture({
    runId,
    taskRunId: runId,
    childSessionKey,
    label: "plugin:" + pluginId,
    generation: 7,
    controllerSessionKey: ownerKey,
    requesterSessionKey: ownerKey,
    expectsCompletionMessage: false,
    completion: { required: false },
    delivery: { status: "not_required" },
    execution: { status: "running", startedByPluginId: pluginId, startedAt: 110 },
  });
  const register = (revision: number) =>
    mutateSubagentRuns(
      [runId],
      () => ({
        value: true,
        managedFlow: { kind: "launch" as const, claim: { ...dispatch.claim, revision }, runId },
        postimages: new Map([[runId, row]]),
      }),
      { context, runs: rows, assertCurrent: dispatch.assertCurrent.bind(dispatch) },
    );
  await expect(register(0)).rejects.toThrow();
  expect(rows.size).toBe(0);
  expect(await flows.get(flowId)).toMatchObject({ revision: 1, stateJson: state });
  expect(await runs.get(runId)).toBeUndefined();
  await register(1);
  const activeWorker = { sessionKey: childSessionKey, runId, taskId: runId, nativeGeneration: 7 };
  expect(await flows.get(flowId)).toMatchObject({ revision: 2, stateJson: { activeWorker } });
  expect(await runs.get(runId)).toMatchObject({
    id: runId,
    parentFlowId: flowId,
    generation: 7,
    runId,
    childSessionKey,
    requesterSessionKey: ownerKey,
  });
  return { flows, runs, rows, context, db, dispatch, row, activeWorker, flowId };
}

it.each([
  { label: "array instead of worker", state: { ...initial, activeWorker: [initial.activeWorker] } },
  { label: "non-record launch outcome", state: { ...initial, launchOutcome: "unknown" } },
])(
  "rejects a malformed native reservation without registering a run ($label)",
  async ({ state }) => {
    await expect(registerWorker(state)).rejects.toThrow(/no longer owns the prelaunch window/);
    const { flows, runs } = open();
    try {
      expect(await flows.list()).toMatchObject([
        { revision: 1, status: "running", stateJson: state },
      ]);
      expect(await runs.get(runId)).toBeUndefined();
      expect(loadSubagentRegistryFromSqlite().has(runId)).toBe(false);
    } finally {
      await Promise.all([flows.close(), runs.close()]);
    }
  },
);

it("retains the native task through an interrupted publisher attachment and a PR retarget", async () => {
  const { flows, runs, activeWorker, flowId } = await registerWorker();
  // The publisher first attaches the run with a null task, then resolves the task separately.
  for (const change of [
    { runId: "replacement" },
    { nativeGeneration: 8 },
    { sessionKey: "agent:main:subagent:replaced" },
  ]) {
    await expect(
      flows.resume({
        flowId,
        expectedRevision: 2,
        status: "running",
        stateJson: {
          activeWorker: { ...activeWorker, ...change, taskId: null },
          launchOutcome: null,
        },
      }),
    ).rejects.toThrow(/does not match its registered task/u);
  }
  const partial = await flows.resume({
    flowId,
    expectedRevision: 2,
    status: "running",
    stateJson: { activeWorker: { ...activeWorker, taskId: null }, launchOutcome: null },
  });
  expect(partial.applied).toBe(true);
  await runs.close();
  await flows.close();
  await closeOpenClawStateDatabaseAsync();
  const reopened = open();
  const persisted = await reopened.flows.get(flowId);
  expect(persisted).toMatchObject({
    revision: 3,
    stateJson: { activeWorker, launchOutcome: null },
  });
  const durable = loadSubagentRegistryFromSqlite().get(runId);
  if (!durable) {
    throw new Error("Lost durable run after publisher interruption");
  }
  reopened.rows.set(runId, durable);
  const retarget = await reopened.flows.setWaiting({
    flowId,
    expectedRevision: 3,
    stateJson: { activeWorker: null, orphanedWorker: activeWorker },
    blockedSummary: "previous review is running",
  });
  expect(retarget.applied).toBe(true);
  await expect(
    reopened.runs.cancel({ taskId: runId, expectedFlow: { flowId, revision: 3 } }),
  ).rejects.toThrow();
  expect(reopened.rows.get(runId)?.killIntent).toBeUndefined();
  await expect(
    reopened.runs.cancel({ taskId: runId, expectedFlow: { flowId, revision: 4 } }),
  ).resolves.toEqual({ cancelled: true });
  expect(reopened.rows.get(runId)?.killIntent?.reason).toBe("killed");
  await reopened.runs.close();
  await reopened.flows.close();
});

it("commits the generation with the registered worker, rejects stale cancellation and reopens both", async () => {
  const { flows, runs, rows, context, db, dispatch, row, activeWorker, flowId } =
    await registerWorker();
  await expect(
    runs.cancel({ taskId: runId, expectedFlow: { flowId, revision: 1 } }),
  ).rejects.toThrow();
  expect(rows.get(runId)?.killIntent).toBeUndefined();
  await expect(
    runs.cancel({ taskId: runId, expectedFlow: { flowId, revision: 2 } }),
  ).resolves.toEqual({ cancelled: true });
  expect(rows.get(runId)?.killIntent?.reason).toEqual("killed");
  // Reproduce an old caller holding the pre-cancel snapshot while the durable worker
  // already owns the first cancellation. It must not overwrite that intent.
  const previous = rows.get(runId);
  if (!previous) {
    throw new Error("Native run missing");
  }
  const stale = new Map([[runId, row]]);
  await expect(
    mutateSubagentRuns(
      [runId],
      () => ({
        value: true,
        managedFlow: {
          kind: "cancel" as const,
          claim: { ...dispatch.claim, revision: 2, runId, taskId: runId, generation: 7 },
        },
        postimages: new Map([
          [runId, { ...row, killIntent: { reason: "killed", requestedAt: 232 } }],
        ]),
      }),
      { context, runs: stale, assertCurrent: dispatch.assertCurrent.bind(dispatch) },
    ),
  ).rejects.toThrow(/native generation changed/);
  expect(stale.get(runId)?.killIntent).toBeUndefined();
  await runs.close();
  expect(await flows.get(flowId)).toMatchObject({ revision: 2 });
  await flows.close();
  await closeOpenClawStateDatabaseAsync();
  const reopened = open();
  expect(reopened.db.path).toBe(db.path);
  expect(await reopened.flows.get(flowId)).toMatchObject({
    revision: 2,
    stateJson: { activeWorker },
  });
  expect(await reopened.runs.get(runId)).toMatchObject({ generation: 7 });
  await reopened.runs.close();
  await reopened.flows.close();
});

it("requires a complete native attempt and rejects ambiguous postimages", () => {
  const claim = { ownerKey, childSessionKey, runId, taskId: "native-task", generation: 7 };
  expect(matchesManagedKillTarget(claim, { ...claim })).toBe(true);
  for (const wrong of [
    { ownerKey: "agent:other:publisher" },
    { childSessionKey: ownerKey },
    { runId: "other" },
    { taskId: runId },
    { generation: 8 },
    { generation: undefined },
    { taskId: undefined },
  ]) {
    expect(matchesManagedKillTarget(claim, { ...claim, ...wrong })).toBe(false);
  }
  for (const generation of [0, -1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 1]) {
    const malformed = { ...claim, generation };
    expect(matchesManagedKillTarget(malformed, malformed)).toBe(false);
  }
  const receipt = { runId, sessionKey: childSessionKey };
  expect(matchesManagedRunReceipt(receipt, { ...receipt })).toBe(true);
  expect(matchesManagedRunReceipt(receipt, undefined)).toBe(false);
  expect(matchesManagedRunReceipt({}, {})).toBe(false);
  expect(matchesManagedRunReceipt(receipt, { runId })).toBe(false);
  expect(matchesManagedRunReceipt(receipt, { ...receipt, sessionKey: ownerKey })).toBe(false);
  const pending = { ...receipt, nativeGeneration: 7, taskId: null };
  expect(matchesManagedAssignment(claim, pending, "kill")).toBe(false);
  expect(matchesManagedAssignment(claim, pending, "observe")).toBe(true);
  expect(matchesManagedAssignment(claim, { ...pending, taskId: claim.taskId }, "kill")).toBe(true);
  const task = { id: claim.taskId, runId, childSessionKey, generation: 7 };
  expect(selectManagedNativeTask([task], claim)).toBe(task);
  expect(selectManagedNativeTask([task, { ...task, generation: 8 }], claim)).toBeUndefined();
  expect(selectManagedRegistration([{ run_id: runId }, { run_id: runId }], runId)).toBeUndefined();
});

it("preserves the expected webhook receipt across an asynchronous handoff", () => {
  const input = { runId, childSessionKey, runtime: "subagent", task: "one" };
  const receipt = captureManagedWebhookRun(input);
  expect(receipt?.matches(input)).toBe(true);
  input.runId = "other";
  expect(receipt?.matches(input)).toBe(false);
  expect(receipt?.matches({ ...input, runId, childSessionKey: ownerKey })).toBe(false);
  expect(receipt?.matches({ ...input, runId, runtime: "acp" })).toBe(false);
  expect(receipt?.matches({ ...input, runId, task: "two" })).toBe(false);
  expect(captureManagedWebhookRun({ ...input, runId: " padded " })).toBeUndefined();
});
