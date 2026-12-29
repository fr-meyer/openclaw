import { isMainThread } from "node:worker_threads";
import { rowToSubagentRunRecord } from "../agents/subagents/registry/subagent-registry.store.codec.js";
import type { SubagentRegistryWrite } from "../agents/subagents/registry/subagent-registry.store.types.js";
import { getPostgresPhysicalFacts } from "../infra/database-engine/physical-facts.js";
import { executeSqliteQuerySync, getNodeSqliteKysely } from "../infra/kysely-sync.js";
import type { OpenClawStateDatabase } from "../state/openclaw-state-db-contract.js";
import type { DB } from "../state/openclaw-state-db.generated.js";

/** Internal native kill admission. IDs alone never create this claim. */
export type ManagedFlowNativeKillClaim = {
  ownerKey: string;
  controllerId: string;
  flowId: string;
  revision: number;
  childSessionKey: string;
  runId: string;
  taskId: string;
  generation: number;
};

export type ManagedFlowNativeLaunchClaim = Pick<
  ManagedFlowNativeKillClaim,
  "ownerKey" | "controllerId" | "flowId" | "revision" | "childSessionKey"
>;
export type ManagedFlowNativeLaunchAuthority = ManagedFlowNativeLaunchClaim & {
  assertCurrent(): void;
};

/** Admission for a newly registered native worker, before its model run starts. */
function bindManagedFlowNativeLaunchInWorker(
  database: OpenClawStateDatabase,
  claim: ManagedFlowNativeLaunchClaim,
  runId: string,
  generation: number,
): void {
  if (isMainThread) {
    throw new Error("Managed flow launch admission requires the state worker");
  }
  if (
    !claim.ownerKey ||
    !claim.controllerId ||
    !claim.flowId ||
    !claim.childSessionKey ||
    !Number.isSafeInteger(claim.revision) ||
    claim.revision < 0 ||
    !runId ||
    !Number.isSafeInteger(generation) ||
    generation < 1
  ) {
    throw new Error("Managed flow launch claim lacks exact identity facts");
  }
  const query = getNodeSqliteKysely<Pick<DB, "flow_runs">>(database.db);
  const flow = executeSqliteQuerySync(
    database.db,
    query
      .selectFrom("flow_runs")
      .select([
        "owner_key",
        "controller_id",
        "sync_mode",
        "status",
        "revision",
        "state_json",
        "cancel_requested_at",
      ])
      .where("flow_id", "=", claim.flowId),
  ).rows[0];
  if (
    !flow ||
    flow.owner_key !== claim.ownerKey ||
    flow.controller_id !== claim.controllerId ||
    flow.sync_mode !== "managed" ||
    flow.status !== "running" ||
    flow.cancel_requested_at != null ||
    flow.revision !== claim.revision ||
    !flow.state_json
  ) {
    throw new Error("Managed flow launch claim changed before native registration");
  }
  let state: unknown;
  try {
    state = JSON.parse(flow.state_json);
  } catch {
    throw new Error("Managed flow launch claim has unreadable state");
  }
  const record =
    state && typeof state === "object" && !Array.isArray(state)
      ? (state as Record<string, unknown>)
      : undefined;
  const worker =
    record?.activeWorker &&
    typeof record.activeWorker === "object" &&
    !Array.isArray(record.activeWorker)
      ? (record.activeWorker as Record<string, unknown>)
      : undefined;
  const launch =
    record?.launchOutcome &&
    typeof record.launchOutcome === "object" &&
    !Array.isArray(record.launchOutcome)
      ? (record.launchOutcome as Record<string, unknown>)
      : undefined;
  if (
    !worker ||
    worker.sessionKey !== claim.childSessionKey ||
    worker.runId != null ||
    worker.taskId != null ||
    worker.nativeGeneration != null ||
    launch?.status !== "unknown" ||
    launch.sessionKey !== claim.childSessionKey
  ) {
    throw new Error("Managed flow launch claim no longer owns the prelaunch window");
  }
  const updated = executeSqliteQuerySync(
    database.db,
    query
      .updateTable("flow_runs")
      .set({
        state_json: JSON.stringify({
          ...record,
          activeWorker: { ...worker, runId, taskId: runId, nativeGeneration: generation },
        }),
        revision: claim.revision + 1,
        updated_at: Date.now(),
      })
      .where("flow_id", "=", claim.flowId)
      .where("revision", "=", claim.revision)
      .returning("flow_id"),
  ).rows;
  if (updated.length !== 1) {
    throw new Error("Managed flow launch claim lost its flow revision");
  }
}

/** Called in the same SQLite transaction that persists the native kill intent. */
function assertManagedFlowNativeKillClaimInWorker(
  database: OpenClawStateDatabase,
  claim: ManagedFlowNativeKillClaim,
): void {
  if (isMainThread) {
    throw new Error("Managed flow kill admission requires the state worker");
  }
  if (
    !claim.ownerKey ||
    !claim.controllerId ||
    !claim.flowId ||
    !claim.childSessionKey ||
    !claim.runId ||
    !claim.taskId ||
    !Number.isSafeInteger(claim.revision) ||
    claim.revision < 0 ||
    !Number.isSafeInteger(claim.generation) ||
    claim.generation < 1
  ) {
    throw new Error("Managed flow kill claim lacks exact identity facts");
  }
  const query = getNodeSqliteKysely<Pick<DB, "flow_runs" | "subagent_runs">>(database.db);
  const flow = executeSqliteQuerySync(
    database.db,
    query
      .selectFrom("flow_runs")
      .select(["owner_key", "controller_id", "sync_mode", "status", "revision", "state_json"])
      .where("flow_id", "=", claim.flowId),
  ).rows[0];
  if (
    !flow ||
    flow.owner_key !== claim.ownerKey ||
    flow.controller_id !== claim.controllerId ||
    flow.sync_mode !== "managed" ||
    ["succeeded", "failed", "cancelled", "lost"].includes(flow.status) ||
    flow.revision !== claim.revision ||
    !flow.state_json
  ) {
    throw new Error("Managed flow kill claim changed before native admission");
  }
  let state: unknown;
  try {
    state = JSON.parse(flow.state_json);
  } catch {
    throw new Error("Managed flow kill claim has unreadable state");
  }
  const record =
    state && typeof state === "object" && !Array.isArray(state)
      ? (state as Record<string, unknown>)
      : undefined;
  const matches = (value: unknown) => {
    const worker =
      value && typeof value === "object" && !Array.isArray(value)
        ? (value as Record<string, unknown>)
        : undefined;
    return (
      worker?.sessionKey === claim.childSessionKey &&
      worker.runId === claim.runId &&
      worker.taskId === claim.taskId &&
      worker.nativeGeneration === claim.generation
    );
  };
  if (!record || (!matches(record.activeWorker) && !matches(record.orphanedWorker))) {
    throw new Error("Managed flow kill claim no longer names its worker");
  }
  const native = executeSqliteQuerySync(
    database.db,
    query.selectFrom("subagent_runs").selectAll().where("run_id", "=", claim.runId),
  ).rows[0];
  if (
    !native ||
    native.child_session_key !== claim.childSessionKey ||
    native.requester_session_key !== claim.ownerKey
  ) {
    throw new Error("Managed flow kill claim native run changed");
  }
  const run = rowToSubagentRunRecord(native);
  const pluginId = claim.controllerId.replace(/\/v1$/u, "");
  if (
    !run ||
    run.label !== "plugin:" + pluginId ||
    run.execution.startedByPluginId !== pluginId ||
    run.execution.status !== "running" ||
    run.execution.endedAt !== undefined ||
    run.controllerSessionKey !== claim.ownerKey ||
    run.killIntent ||
    run.killReconciliation ||
    (run.taskRunId ?? native.run_id) !== claim.taskId ||
    run.generation !== claim.generation
  ) {
    throw new Error("Managed flow kill claim native generation changed");
  }
}

// Executed by the existing subagent writer before its upsert, in the same
// transaction. A rejected write must leave both tables unchanged.
export function applyManagedFlowClaimInWorker(
  database: OpenClawStateDatabase,
  input: SubagentRegistryWrite,
): void {
  const action = input.managedFlow;
  if (!action || isMainThread || getPostgresPhysicalFacts(database.db)) {
    throw new Error("Managed registration requires a SQLite state worker");
  }
  const { claim } = action;
  const runId = action.kind === "launch" ? action.runId : action.claim.runId;
  const candidates = input.values.filter((row) => row.run_id === runId);
  const row = candidates.length === 1 ? candidates[0] : undefined;
  const run = row && rowToSubagentRunRecord(row);
  const pluginId = claim.controllerId.replace(/\/v1$/u, "");
  if (
    !run ||
    !pluginId ||
    claim.controllerId !== pluginId + "/v1" ||
    run.childSessionKey !== claim.childSessionKey ||
    run.requesterSessionKey !== claim.ownerKey ||
    run.controllerSessionKey !== claim.ownerKey ||
    run.label !== "plugin:" + pluginId ||
    !run.generation ||
    run.generation < 1 ||
    run.execution.endedAt !== undefined ||
    run.killReconciliation ||
    run.execution.status !== "running" ||
    run.execution.startedByPluginId !== pluginId ||
    input.deleteRunIds.includes(runId)
  ) {
    throw new Error("Managed operation does not match its native worker");
  }
  if (action.kind === "cancel") {
    if (
      !run.killIntent ||
      action.claim.generation !== run.generation ||
      action.claim.taskId !== (run.taskRunId ?? runId)
    ) {
      throw new Error("Managed cancellation is missing its native intent");
    }
    assertManagedFlowNativeKillClaimInWorker(database, action.claim);
    return;
  }
  const query = getNodeSqliteKysely<Pick<DB, "subagent_runs">>(database.db);
  if (
    action.kind !== "launch" ||
    run.killIntent ||
    run.taskRunId !== runId ||
    executeSqliteQuerySync(
      database.db,
      query.selectFrom("subagent_runs").select("run_id").where("run_id", "=", runId),
    ).rows.length
  ) {
    throw new Error("Managed launch requires a fresh native run");
  }
  bindManagedFlowNativeLaunchInWorker(database, claim, runId, run.generation);
}
