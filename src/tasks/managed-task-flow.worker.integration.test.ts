import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { isDeepStrictEqual } from "node:util";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import {
  createSubagentStoreRunFixture,
  saveSubagentRegistryToSqlite,
} from "../agents/subagents/registry/subagent-registry-state.fixture.test-support.js";
import { executeSqliteQuerySync, getNodeSqliteKysely } from "../infra/kysely-sync.js";
import { createSqliteWorkerWriteAdmission } from "../infra/sqlite-worker-store.js";
import type { DB } from "../state/openclaw-state-db.generated.js";
import {
  closeOpenClawStateDatabaseAsync,
  openOpenClawStateDatabase,
  runOpenClawStateWriteTransaction,
} from "../state/openclaw-state-db.js";
import { captureOpenClawStateWorkerContext } from "../state/openclaw-state-worker-context.js";
import { runOpenClawStateWorkerOperation } from "../state/openclaw-state-worker-store.js";
import { createManagedTaskFlowHost } from "./managed-task-flow-host.js";
import { createManagedTaskFlowExecute } from "./managed-task-flow-transport.js";

let tempStateDir: string;
beforeEach(async () => {
  tempStateDir = await fs.mkdtemp(path.join(os.tmpdir(), "openclaw-flow-sqlite-"));
  vi.stubEnv("OPENCLAW_STATE_DIR", tempStateDir);
});
afterEach(async () => {
  await closeOpenClawStateDatabaseAsync();
  vi.unstubAllEnvs();
  await fs.rm(tempStateDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
});
function open() {
  const db = openOpenClawStateDatabase();
  const context = captureOpenClawStateWorkerContext({ path: db.path });
  return {
    context,
    execute: createManagedTaskFlowExecute(context),
    authority: { assertCurrent: () => context.admission.assertCurrent() },
  };
}
const owner = { ownerKey: "agent:main:publisher", controllerId: "publisher/v1" };
it("writes through the shared actor and reads from the same admitted owner", async () => {
  const { execute, authority } = open();
  const create = {
    type: "tasks.managedFlows.create" as const,
    input: {
      ...owner,
      goal: "Review an exact revision",
      stateJson: { revision: "first" },
      dedupe: { stateFields: ["revision"] },
    },
  };
  const flow = await execute(create, authority);
  expect(flow.revision).toBe(0);
  expect(await execute(create, authority)).toMatchObject({
    flowId: flow.flowId,
    deduplicated: true,
  });
  const read = {
    type: "tasks.managedFlows.get",
    input: { ...owner, flowId: flow.flowId },
  } as const;
  expect(await execute(read, authority)).toEqual(flow);
  expect(
    await execute({ ...read, input: { ...read.input, ownerKey: "agent:other:owner" } }, authority),
  ).toBeUndefined();
  expect(
    await execute({ ...read, input: { ...read.input, controllerId: "other/v1" } }, authority),
  ).toBeUndefined();
  expect(await execute({ type: "tasks.managedFlows.list", input: owner }, authority)).toEqual([
    flow,
  ]);
  const capacitySnapshot = await execute(
    {
      type: "tasks.managedFlows.capacitySnapshot",
      input: { ...owner, ownerSessionKeys: [owner.ownerKey] },
    },
    authority,
  );
  const reserve = {
    type: "tasks.managedFlows.reserve",
    input: {
      ...owner,
      flowId: flow.flowId,
      expectedRevision: 0,
      mutation: "resume",
      status: "running",
      capacitySnapshot,
    },
  } as const;
  expect(await execute(reserve, authority)).toMatchObject({
    applied: true,
    flow: { revision: 1, status: "running" },
  });
  expect(await execute(reserve, authority)).toMatchObject({
    applied: false,
    code: "revision_conflict",
  });
  expect(
    await execute({ ...reserve, input: { ...reserve.input, expectedRevision: 1 } }, authority),
  ).toMatchObject({ applied: false, code: "capacity_snapshot_conflict" });
  expect(
    await execute(
      {
        type: "tasks.managedFlows.mutate",
        input: { ...owner, flowId: flow.flowId, expectedRevision: 1, mutation: "finish" },
      },
      authority,
    ),
  ).toMatchObject({ applied: true, flow: { revision: 2, status: "succeeded" } });
  expect(
    await execute(
      {
        type: "tasks.runs.get",
        input: { ...owner, taskId: "absent", legacyOwnerObservation: false },
      },
      authority,
    ),
  ).toBeUndefined();
  expect(
    await execute(
      { type: "tasks.runs.list", input: { ...owner, legacyOwnerObservation: false } },
      authority,
    ),
  ).toEqual([]);
  await closeOpenClawStateDatabaseAsync();
  const reopened = open();
  expect(await reopened.execute(read, reopened.authority)).toMatchObject({
    revision: 2,
    status: "succeeded",
  });
});

it("keeps a scoped delivery receipt after a terminal transition and a native reopen", async () => {
  const { execute, authority } = open();
  const delivery = {
    deliveryId: "installation/route/sender/publication-1",
    payloadSha256: "c".repeat(64),
  };
  const create = {
    type: "tasks.managedFlows.create" as const,
    input: { ...owner, goal: "Review one delivery", delivery },
  };
  const pair = await Promise.all([execute(create, authority), execute(create, authority)]);
  expect(new Set(pair.map((result) => result.flowId)).size).toBe(1);
  expect(pair.filter((result) => result.deduplicated)).toHaveLength(1);
  const [first] = pair;
  const { flowId } = first;
  await execute(
    {
      type: "tasks.managedFlows.mutate",
      input: {
        ...owner,
        flowId,
        expectedRevision: 0,
        mutation: "finish",
        stateJson: { updated: true },
      },
    },
    authority,
  );
  await closeOpenClawStateDatabaseAsync();
  const reopened = open();
  expect(await reopened.execute(create, reopened.authority)).toMatchObject({
    deduplicated: true,
    flowId,
    status: "succeeded",
    stateJson: { updated: true },
  });
  await expect(
    reopened.execute(
      {
        ...create,
        input: { ...create.input, delivery: { ...delivery, payloadSha256: "d".repeat(64) } },
      },
      reopened.authority,
    ),
  ).rejects.toThrow("Managed task delivery identity conflict");
  await expect(
    reopened.execute(
      { ...create, input: { ...create.input, dedupe: { stateFields: ["id"] } } },
      reopened.authority,
    ),
  ).rejects.toThrow("Invalid managed task delivery identity");
  const foreign = await reopened.execute(
    { ...create, input: { ...create.input, controllerId: "other/v1" } },
    reopened.authority,
  );
  expect(foreign.controllerId).toBe("other/v1");
  expect(foreign.deduplicated).toBeUndefined();
  expect(new Set([flowId, foreign.flowId]).size).toBe(2);
  expect(
    await reopened.execute({ type: "tasks.managedFlows.list", input: owner }, reopened.authority),
  ).toHaveLength(1);
});

it("does not commit a revoked operation or settle an observation after closure", async () => {
  const { context, execute, authority } = open();
  const create = {
    type: "managedTasks.create" as const,
    input: { ...owner, goal: "Abort before commit" },
  };
  const stages: string[] = [];
  await expect(
    runOpenClawStateWorkerOperation(context, (scope) => scope.execute(create), {
      assertCurrent: authority.assertCurrent,
      createAdmission: createSqliteWorkerWriteAdmission(
        (request) => {
          stages.push(request.stage);
          if (request.stage === "commit") {
            throw new Error("Controller closed at commit");
          }
        },
        [context.admission.databasePath],
      ),
    }),
  ).rejects.toThrow("Controller closed at commit");
  expect(stages).toEqual(["transaction", "commit"]);
  const list = { type: "tasks.managedFlows.list" as const, input: owner };
  expect(await execute(list, authority)).toEqual([]);
  let closed = false;
  const pending = execute(list, {
    assertCurrent() {
      if (closed) {
        throw new Error("Session expired");
      }
    },
  });
  closed = true;
  await expect(pending).rejects.toThrow("Session expired");
});

it("limits a trusted report to one observed native run and one approved transition", async () => {
  const run = createSubagentStoreRunFixture({
    runId: "worker-1",
    taskRunId: "task-1",
    generation: 7,
    label: "plugin:publisher",
    requesterSessionKey: owner.ownerKey,
    execution: { status: "running", startedAt: 90 },
    completion: { required: true },
    delivery: { status: "pending" },
  });

  saveSubagentRegistryToSqlite(new Map([[run.runId, run]]));
  const { execute, authority } = open();
  const worker = {
    childSessionKey: run.childSessionKey,
    runId: run.runId,
    taskId: "task-1",
    generation: 7,
  };
  const { flowId } = await execute(
    {
      type: "tasks.managedFlows.create",
      input: {
        ...owner,
        goal: "Review",
        status: "running",
        stateJson: {
          activeWorker: {
            sessionKey: worker.childSessionKey,
            runId: worker.runId,
            nativeGeneration: 7,
            taskId: worker.taskId,
          },
        },
      },
    },
    authority,
  );
  const expected = { flowId, expectedRevision: 0, stateJson: { phase: "waiting_review" } };
  const approved = { ...expected, ...owner, mutation: "setWaiting" };
  const bind = (generation = 7) => {
    let live = true;
    const host = createManagedTaskFlowHost({
      assertCurrent: authority.assertCurrent,
      execute,
      cancel: async () => {
        throw new Error("Unexpected cancellation");
      },
      bindSessionAuthority: () => ({
        ...owner,
        access: "report",
        legacyOwnerObservation: false,
        assertOwnerSelection() {
          throw new Error("Unexpected owner selection");
        },
        assertCurrent() {
          if (!live) {
            throw new Error("Reviewer retired");
          }
        },
        report: {
          flowId,
          expectedRevision: 0,
          worker: { ...worker, generation },
          accepts: (input) => isDeepStrictEqual(input, approved),
        },
      }),
    });
    const session = { sessionKey: owner.ownerKey };
    expect(() => host.runs.bindSession(session)).toThrow(/dedicated flow binding/);
    return {
      flows: host.managedFlows.bindSession(session),
      retire: () => {
        live = false;
      },
    };
  };
  const { flows } = bind();
  const other = bind();
  const stale = bind(6);
  const revoked = bind();
  const changed = bind();
  try {
    await expect(stale.flows.get(flowId)).rejects.toThrow(/claimed active run/);
    await expect(flows.get("other")).resolves.toBeUndefined();
    await expect(flows.setWaiting(expected)).rejects.toThrow(/exact current native flow/);
    await expect(flows.list()).rejects.toThrow(/cannot control/);
    await expect(flows.capacitySnapshot({ ownerSessionKeys: [owner.ownerKey] })).rejects.toThrow(
      /cannot control/,
    );
    await expect(
      flows.createManaged({ controllerId: owner.controllerId, goal: "different" }),
    ).rejects.toThrow(/cannot control/);
    await expect(
      flows.captureNativeLaunch({ ...expected, childSessionKey: worker.childSessionKey }),
    ).rejects.toThrow(/cannot control/);
    await expect(
      flows.reserve({
        ...expected,
        capacitySnapshot: { ownerSessionKeys: [owner.ownerKey], snapshot: [], flows: [] },
      }),
    ).rejects.toThrow(/cannot control/);
    for (const current of [flows, other.flows, revoked.flows, changed.flows]) {
      await expect(current.get(flowId)).resolves.toMatchObject({ flowId, revision: 0 });
    }
    const injected = { ...expected, nativeWorkerGrant: worker };
    await expect(flows.setWaiting(injected)).rejects.toThrow(/exact current native flow/);
    await expect(flows.setWaiting({ ...expected, expectedRevision: 1 })).rejects.toThrow(
      /exact current native flow/,
    );
    await expect(changed.flows.finish(expected)).rejects.toThrow(/authenticated transition/);
    const expired = revoked.flows.setWaiting(expected);
    revoked.retire();
    await expect(expired).rejects.toThrow(/Reviewer retired/);
    const accepted = flows.setWaiting(expected);
    await expect(flows.setWaiting(expected)).rejects.toThrow(/exact current native flow/);
    await expect(accepted).resolves.toMatchObject({ applied: true, flow: { flowId, revision: 1 } });
    await expect(flows.get(flowId)).resolves.toBeUndefined();
    await expect(other.flows.setWaiting(expected)).rejects.toThrow(/claim changed/);
    await expect(
      execute({ type: "tasks.managedFlows.get", input: { ...owner, flowId } }, authority),
    ).resolves.toMatchObject({ revision: 1, stateJson: expected.stateJson });
  } finally {
    await Promise.all(
      [flows, other.flows, stale.flows, revoked.flows, changed.flows].map((f) => f.close()),
    );
  }
});

it("binds the exact parent and generation, preserves uncertain results and rejects competing native identities", async () => {
  const run = createSubagentStoreRunFixture({
    runId: "worker-1",
    taskRunId: "task-1",
    generation: 7,
    label: "plugin:publisher",
    requesterSessionKey: owner.ownerKey,
    execution: { status: "running", startedAt: 90 },
    completion: { required: true },
    delivery: { status: "pending" },
  });
  const unknown = createSubagentStoreRunFixture({
    runId: "worker-2",
    generation: 3,
    label: run.label,
    requesterSessionKey: owner.ownerKey,
    childSessionKey: "agent:worker:subagent:second",
    execution: {
      status: "terminal",
      endedAt: 120,
      outcome: { status: "error", error: "Interrupted" },
    },
    endedReason: "gateway-restart",
    completion: { required: true },
    delivery: { status: "pending" },
  });
  saveSubagentRegistryToSqlite(
    new Map([
      [run.runId, run],
      [unknown.runId, unknown],
    ]),
  );
  const { execute, authority } = open();
  const activeWorker = {
    sessionKey: run.childSessionKey,
    runId: run.runId,
    nativeGeneration: 7,
    taskId: "task-1",
  };
  const { flowId } = await execute(
    {
      type: "tasks.managedFlows.create",
      input: {
        ...owner,
        goal: "Observe the original worker",
        status: "running",
        stateJson: { activeWorker },
      },
    },
    authority,
  );
  const get = {
    type: "tasks.runs.get" as const,
    input: { ...owner, taskId: activeWorker.taskId, legacyOwnerObservation: false },
  };
  const list = {
    type: "tasks.runs.list" as const,
    input: { ...owner, legacyOwnerObservation: false },
  };
  expect(await execute(get, authority)).toMatchObject({
    id: "task-1",
    runId: "worker-1",
    parentFlowId: flowId,
    status: "running",
    generation: 7,
  });
  expect(
    await execute({ ...get, input: { ...get.input, taskId: unknown.runId } }, authority),
  ).toMatchObject({ status: "unknown", deliveryStatus: "pending", error: "Interrupted" });
  expect(
    await execute({ ...get, input: { ...get.input, ownerKey: "agent:main:other" } }, authority),
  ).toBeUndefined();
  expect(
    await execute({ ...get, input: { ...get.input, controllerId: "other/v1" } }, authority),
  ).toBeUndefined();
  await expect(
    execute({ ...get, input: { ...get.input, legacyOwnerObservation: true } }, authority),
  ).rejects.toThrow("Unscoped legacy");
  const grant = {
    childSessionKey: run.childSessionKey,
    runId: run.runId,
    generation: 7,
    taskId: "task-1",
  };
  const mutate = {
    type: "tasks.managedFlows.mutate" as const,
    input: {
      ...owner,
      flowId,
      mutation: "setWaiting" as const,
      expectedRevision: 0,
      nativeWorkerGrant: grant,
    },
  };
  await expect(
    execute(
      { ...mutate, input: { ...mutate.input, nativeWorkerGrant: { ...grant, generation: 6 } } },
      authority,
    ),
  ).rejects.toThrow("claimed active run");
  expect(await execute(mutate, authority)).toMatchObject({ applied: true, flow: { revision: 1 } });
  await closeOpenClawStateDatabaseAsync();
  const other = { ...run, runId: "worker-3" };
  saveSubagentRegistryToSqlite(
    new Map([
      [run.runId, run],
      [other.runId, other],
    ]),
  );
  const reopened = open();
  await expect(reopened.execute(get, reopened.authority)).rejects.toThrow(
    "Conflicting managed task run identity",
  );
  await expect(reopened.execute(list, reopened.authority)).rejects.toThrow(
    "Conflicting managed task run identity",
  );
});

it("refuses the same task ID pointing at different legacy and native runs on both read paths", async () => {
  const run = createSubagentStoreRunFixture({
    runId: "native-run",
    taskRunId: "ambiguous-id",
    generation: 2,
    label: "plugin:publisher",
    requesterSessionKey: owner.ownerKey,
  });
  saveSubagentRegistryToSqlite(new Map([[run.runId, run]]));
  runOpenClawStateWriteTransaction(({ db }) => {
    const store = getNodeSqliteKysely<Pick<DB, "task_runs">>(db);
    executeSqliteQuerySync(
      db,
      store.insertInto("task_runs").values({
        task_id: "ambiguous-id",
        run_id: "older-run",
        runtime: "subagent",
        owner_key: owner.ownerKey,
        requester_session_key: owner.ownerKey,
        child_session_key: run.childSessionKey,
        label: "plugin:publisher",
        task: "Review unknown run",
        scope_kind: "session",
        status: "running",
        delivery_status: "pending",
        notify_policy: "silent",
        created_at: 10,
      }),
    );
  });
  const { execute, authority } = open();
  const input = { ...owner, legacyOwnerObservation: false };
  await expect(
    execute({ type: "tasks.runs.get", input: { ...input, taskId: "ambiguous-id" } }, authority),
  ).rejects.toThrow("Conflicting managed task run identity");
  await expect(execute({ type: "tasks.runs.list", input }, authority)).rejects.toThrow(
    "Conflicting managed task run identity",
  );
});
