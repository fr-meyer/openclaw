import { createHash, randomUUID } from "node:crypto";
import { isMainThread } from "node:worker_threads";
import { isRecord } from "@openclaw/normalization-core/record-coerce";
import type { Insertable, Selectable, Updateable } from "kysely";
import {
  SUBAGENT_ENDED_REASON_COMPLETE,
  SUBAGENT_ENDED_REASON_GATEWAY_RESTART,
  SUBAGENT_ENDED_REASON_KILLED,
} from "../agents/subagents/registry/subagent-lifecycle-events.js";
import { rowToSubagentRunRecord } from "../agents/subagents/registry/subagent-registry.store.codec.js";
import type { SubagentRunRecord } from "../agents/subagents/registry/subagent-registry.types.js";
import {
  isManagedLaunchRegistration,
  matchesManagedAssignment,
  matchesManagedLaunchAcknowledgment,
  matchesManagedParent,
  matchesManagedRunReceipt,
  selectManagedNativeTask,
} from "../config/sessions/managed-task-run-custody.js";
import {
  executeSqliteQuerySync,
  getNodeSqliteKysely,
  sqliteStringSet,
} from "../infra/kysely-sync.js";
import { isPostgresSqlConnection, type EngineConnection } from "../infra/sql-connection.js";
import { runSqliteReadSnapshotSync } from "../infra/sqlite-transaction.js";
import type { SqliteWorkerCommand } from "../infra/sqlite-worker-contract.js";
import {
  deferSqliteWorkerCommitReceipt,
  requestSqliteWorkerOperationAdmission,
} from "../infra/sqlite-worker-operation-admission.js";
import { isIncognitoSessionKey, parseAgentSessionKey } from "../routing/session-key.js";
import type { DB } from "../state/openclaw-state-db.generated.js";
import type { WorkerWriteOperationContext } from "../state/worker-operation-registry.js";
import {
  managedTaskFlowStatuses,
  type ManagedTaskCapacitySnapshot,
  type ManagedTaskFlowRecord,
  type ManagedTaskFlowReadOperations,
  type ManagedTaskFlowNativeWorkerGrant,
  type ManagedTaskFlowWriteOperations,
  type ManagedTaskJson,
  type ManagedTaskRunRecord,
} from "./managed-task-flow-contract.js";

type Database = Pick<DB, "flow_runs" | "task_runs" | "subagent_runs">;
type FlowRow = Selectable<DB["flow_runs"]>;
type TaskRow = Selectable<DB["task_runs"]>;
type DataSource = { db: EngineConnection };
function assertSQLite(db: EngineConnection) {
  if (isPostgresSqlConnection(db)) {
    throw new Error("Managed tasks require the admitted SQLite store");
  }
}

function assertWorker(): void {
  if (isMainThread) {
    throw new Error("Managed task-flow storage requires its admitted SQLite worker");
  }
}
function required(value: unknown, label: string): string {
  const normalized = typeof value === "string" ? value.trim() : "";
  if (
    !normalized ||
    normalized !== value ||
    normalized.includes("\0") ||
    !normalized.isWellFormed()
  ) {
    throw new Error(`${label} is required`);
  }
  return normalized;
}
function persistentOwner(value: unknown, label: string): string {
  const key = required(value, label);
  if (!parseAgentSessionKey(key) || isIncognitoSessionKey(key)) {
    throw new Error(`${label} must identify a persistent agent session`);
  }
  return key;
}
function integer(value: number, label: string): number {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`${label} must be a nonnegative safe integer`);
  }
  return value;
}
function isJson(value: unknown): value is ManagedTaskJson {
  if (value === null || typeof value === "string" || typeof value === "boolean") {
    return true;
  }
  if (typeof value === "number") {
    return Number.isFinite(value);
  }
  if (Array.isArray(value)) {
    return value.every(isJson);
  }
  return (
    typeof value === "object" &&
    (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
    Object.values(value).every(isJson)
  );
}
function decodeJson(encoded: string): ManagedTaskJson {
  const value: unknown = JSON.parse(encoded);
  if (!isJson(value)) {
    throw new Error("Invalid persisted managed task JSON");
  }
  return value;
}
function encodeJson(value: ManagedTaskJson): string {
  if (!isJson(value)) {
    throw new Error("Invalid managed task JSON");
  }
  return JSON.stringify(value);
}
function decodeFlow(row: FlowRow): ManagedTaskFlowRecord {
  const status = managedTaskFlowStatuses.find((value) => value === row.status);
  const notifyPolicy = (["done_only", "state_changes", "silent"] as const).find(
    (value) => value === row.notify_policy,
  );
  if (row.sync_mode !== "managed" || !status || !notifyPolicy) {
    throw new Error("Invalid persisted managed task-flow state");
  }
  return {
    flowId: row.flow_id,
    syncMode: "managed",
    ownerKey: row.owner_key,
    revision: integer(row.revision, "Flow revision"),
    status,
    notifyPolicy,
    goal: row.goal,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    ...(row.controller_id === null ? {} : { controllerId: row.controller_id }),
    ...(row.current_step === null ? {} : { currentStep: row.current_step }),
    ...(row.blocked_task_id === null ? {} : { blockedTaskId: row.blocked_task_id }),
    ...(row.blocked_summary === null ? {} : { blockedSummary: row.blocked_summary }),
    ...(row.state_json === null ? {} : { stateJson: decodeJson(row.state_json) }),
    ...(row.wait_json === null ? {} : { waitJson: decodeJson(row.wait_json) }),
    ...(row.cancel_requested_at === null ? {} : { cancelRequestedAt: row.cancel_requested_at }),
    ...(row.ended_at === null ? {} : { endedAt: row.ended_at }),
  };
}
function decodeTask(row: TaskRow): ManagedTaskRunRecord {
  return {
    observationSource: "legacy-task",
    id: row.task_id,
    runtime: row.runtime,
    ownerKey: row.owner_key,
    scopeKind: row.scope_kind,
    task: row.task,
    status: row.status,
    deliveryStatus: row.delivery_status,
    notifyPolicy: row.notify_policy,
    createdAt: row.created_at,
    ...(row.task_kind === null ? {} : { taskKind: row.task_kind }),
    ...(row.source_id === null ? {} : { sourceId: row.source_id }),
    ...(row.requester_session_key === null
      ? {}
      : { requesterSessionKey: row.requester_session_key }),
    ...(row.child_session_key === null ? {} : { childSessionKey: row.child_session_key }),
    ...(row.parent_flow_id === null ? {} : { parentFlowId: row.parent_flow_id }),
    ...(row.parent_task_id === null ? {} : { parentTaskId: row.parent_task_id }),
    ...(row.agent_id === null ? {} : { agentId: row.agent_id }),
    ...(row.requester_agent_id === null ? {} : { requesterAgentId: row.requester_agent_id }),
    ...(row.run_id === null ? {} : { runId: row.run_id }),
    ...(row.label === null ? {} : { label: row.label }),
    ...(row.started_at === null ? {} : { startedAt: row.started_at }),
    ...(row.ended_at === null ? {} : { endedAt: row.ended_at }),
    ...(row.last_event_at === null ? {} : { lastEventAt: row.last_event_at }),
    ...(row.cleanup_after === null ? {} : { cleanupAfter: row.cleanup_after }),
    ...(row.tool_use_count === null ? {} : { toolUseCount: row.tool_use_count }),
    ...(row.last_tool_name === null ? {} : { lastToolName: row.last_tool_name }),
    ...(row.error === null ? {} : { error: row.error }),
    ...(row.progress_summary === null ? {} : { progressSummary: row.progress_summary }),
    ...(row.terminal_summary === null ? {} : { terminalSummary: row.terminal_summary }),
    ...(row.terminal_outcome === null ? {} : { terminalOutcome: row.terminal_outcome }),
    ...(row.detail_json === null ? {} : { detail: decodeJson(row.detail_json) }),
  };
}

function projectSubagent(
  entry: SubagentRunRecord,
  ownerKey: string,
  controllerId: string,
): ManagedTaskRunRecord | undefined {
  const pluginId = controllerId.replace(/\/v1$/, "");
  if (
    entry.label !== `plugin:${pluginId}` ||
    (entry.childSessionKey !== ownerKey &&
      entry.requesterSessionKey !== ownerKey &&
      entry.controllerSessionKey !== ownerKey) ||
    entry.completionTarget === "parent" ||
    entry.collect ||
    entry.runId.startsWith("taskflow:")
  ) {
    return undefined;
  }
  const execution = entry.execution;
  const recorded = execution.outcome;
  const outcome =
    entry.endedReason === SUBAGENT_ENDED_REASON_GATEWAY_RESTART ? undefined : recorded;
  const terminal = execution.status === "terminal" && execution.endedAt !== undefined;
  const status =
    execution.status === "queued" || execution.status === "running"
      ? execution.status
      : terminal && entry.endedReason === SUBAGENT_ENDED_REASON_KILLED
        ? "cancelled"
        : terminal && outcome?.status === "timeout"
          ? "timed_out"
          : terminal && outcome?.status === "error"
            ? "failed"
            : terminal &&
                outcome?.status === "ok" &&
                entry.endedReason === SUBAGENT_ENDED_REASON_COMPLETE
              ? "succeeded"
              : "unknown";
  return {
    observationSource: "native-subagent",
    id: entry.taskRunId ?? entry.runId,
    runtime: "subagent",
    ownerKey: entry.requesterSessionKey,
    scopeKind: "session",
    task: entry.task,
    status,
    deliveryStatus: entry.delivery?.status ?? "not_required",
    notifyPolicy: entry.expectsCompletionMessage ? "done_only" : "silent",
    createdAt: entry.createdAt,
    runId: entry.runId,
    label: entry.label,
    requesterSessionKey: entry.requesterSessionKey,
    childSessionKey: entry.childSessionKey,
    generation: entry.generation,
    startedAt: execution.startedAt,
    endedAt: execution.endedAt,
    error: recorded && "error" in recorded ? recorded.error : undefined,
    terminalOutcome: status === "succeeded" ? "completed" : terminal ? outcome?.status : undefined,
  };
}

function scopedRuns(
  database: DataSource,
  ownerKey: string,
  controllerId: string,
): ManagedTaskRunRecord[] {
  const { db } = database;
  const store = getNodeSqliteKysely<Database>(db);
  const label = `plugin:${controllerId.replace(/\/v1$/, "")}`;
  const limit = 4096;
  const flows = executeSqliteQuerySync(
    db,
    store
      .selectFrom("flow_runs")
      .select(["flow_id", "state_json"])
      .where("owner_key", "=", ownerKey)
      .where("controller_id", "=", controllerId)
      .where("sync_mode", "=", "managed")
      .limit(limit + 1),
  ).rows;
  const legacy = executeSqliteQuerySync(
    db,
    store
      .selectFrom("task_runs")
      .selectAll()
      .where("owner_key", "=", ownerKey)
      .where((eb) =>
        eb.or([
          eb("label", "=", label),
          eb.exists(
            eb
              .selectFrom("flow_runs")
              .select("flow_id")
              .whereRef("flow_runs.flow_id", "=", "task_runs.parent_flow_id")
              .where("flow_runs.sync_mode", "=", "managed")
              .where("flow_runs.controller_id", "=", controllerId),
          ),
        ]),
      )
      .limit(limit + 1),
  ).rows;
  const nativeRows = executeSqliteQuerySync(
    db,
    store
      .selectFrom("subagent_runs")
      .selectAll()
      .where("requester_session_key", "=", ownerKey)
      .limit(limit + 1),
  ).rows;
  if (flows.length > limit || nativeRows.length > limit || legacy.length > limit) {
    throw new Error("Managed task observation exceeds its bounded session");
  }
  const flowIds = new Set(flows.map((flow) => flow.flow_id));
  const parents = new Map<
    string,
    { flowId: string; child: string; generation: number; taskId?: string }
  >();
  for (const { flow_id: flowId, state_json } of flows) {
    if (state_json === null) {
      continue;
    }
    const state = decodeJson(state_json);
    if (!state || typeof state !== "object" || Array.isArray(state)) {
      continue;
    }
    for (const ref of [state.activeWorker, state.orphanedWorker]) {
      if (!ref || typeof ref !== "object" || Array.isArray(ref) || ref.runId == null) {
        continue;
      }
      if (
        typeof ref.runId !== "string" ||
        typeof ref.sessionKey !== "string" ||
        typeof ref.nativeGeneration !== "number" ||
        !Number.isSafeInteger(ref.nativeGeneration) ||
        ref.nativeGeneration < 1 ||
        (ref.taskId != null && typeof ref.taskId !== "string") ||
        parents.has(ref.runId)
      ) {
        throw new Error("Ambiguous managed task parent or missing native generation");
      }
      parents.set(ref.runId, {
        flowId,
        child: ref.sessionKey,
        generation: ref.nativeGeneration,
        taskId: ref.taskId ?? undefined,
      });
    }
  }
  const byId = new Map<string, ManagedTaskRunRecord>();
  const aliases = new Map<string, string>();
  const register = (record: ManagedTaskRunRecord) => {
    const taskId = required(record.id, "Task ID");
    const runId = required(record.runId ?? "", "Native run ID");
    for (const token of [taskId, runId]) {
      const previous = aliases.get(token);
      if (previous !== undefined && previous !== taskId) {
        throw new Error("Competing managed task identifiers");
      }
      aliases.set(token, taskId);
    }
    if (
      record.runtime !== "subagent" ||
      record.scopeKind !== "session" ||
      record.requesterSessionKey !== ownerKey ||
      !record.childSessionKey ||
      (record.label !== undefined && record.label !== label) ||
      (record.parentFlowId !== undefined && !flowIds.has(record.parentFlowId))
    ) {
      throw new Error("Managed task does not match its session and controller");
    }
    const prior = byId.get(taskId);
    if (
      prior &&
      (prior.observationSource !== "legacy-task" ||
        !matchesManagedRunReceipt(
          { runId, sessionKey: record.childSessionKey },
          { runId: prior.runId, sessionKey: prior.childSessionKey },
        ) ||
        (prior.status !== record.status &&
          prior.status !== "queued" &&
          !(prior.status === "running" && record.status !== "queued")))
    ) {
      throw new Error("Conflicting managed task run identity");
    }
    const parent = parents.get(runId);
    if (record.observationSource === "native-subagent" && parent) {
      if (!matchesManagedParent(record, parent, prior?.parentFlowId)) {
        throw new Error("Managed task worker generation or parent changed");
      }
      record.parentFlowId = parent.flowId;
    } else if (prior?.parentFlowId) {
      throw new Error("Missing managed task native parent binding");
    }
    byId.set(taskId, record);
  };
  for (const row of legacy) {
    register(decodeTask(row));
  }
  for (const row of nativeRows) {
    const decoded = rowToSubagentRunRecord(row);
    if (!decoded) {
      throw new Error("Invalid managed task worker observation");
    }
    const task = projectSubagent(decoded, ownerKey, controllerId);
    if (task) {
      register(task);
    }
  }
  if (aliases.size) {
    const tokens = sqliteStringSet([...aliases.keys()]);
    const references = executeSqliteQuerySync(
      db,
      store
        .selectFrom("task_runs")
        .select(["task_id", "run_id", "owner_key"])
        .where("runtime", "=", "subagent")
        .where((eb) => eb.or([eb("task_id", "in", tokens), eb("run_id", "in", tokens)]))
        .limit(limit + 1),
    ).rows;
    const legacyIds = new Set(legacy.map((row) => row.task_id));
    if (
      references.length !== legacyIds.size ||
      references.some((row) => row.owner_key !== ownerKey || !legacyIds.has(row.task_id))
    ) {
      throw new Error("Conflicting legacy managed task identity");
    }
  }
  return [...byId.values()].toSorted(
    (a, b) => b.createdAt - a.createdAt || a.id.localeCompare(b.id),
  );
}

// Native registration commits the task and run together. The controller first
// acknowledges just the run, then looks the task up in a separate await. Keep
// the committed identity available to orphan cleanup across that interruption.
function preserveRegisteredTaskId(
  database: DataSource,
  current: ManagedTaskFlowRecord,
  controllerId: string,
  next: ManagedTaskJson,
): ManagedTaskJson {
  const record = (value: ManagedTaskJson | undefined) =>
    value && typeof value === "object" && !Array.isArray(value) ? value : undefined;
  const prior = record(current.stateJson);
  const launch = record(prior?.launchOutcome);
  const registered = record(prior?.activeWorker);
  const state = record(next);
  const worker = record(state?.activeWorker);
  if (
    current.status !== "running" ||
    launch?.status !== "unknown" ||
    state?.launchOutcome !== null ||
    worker?.taskId !== null ||
    !registered ||
    typeof registered.taskId !== "string" ||
    !isManagedLaunchRegistration(registered)
  ) {
    return next;
  }
  if (
    launch.sessionKey !== registered.sessionKey ||
    !matchesManagedLaunchAcknowledgment(
      registered,
      worker,
      current.flowId,
      scopedRuns(database, current.ownerKey, controllerId),
    )
  ) {
    throw new Error("Managed launch acknowledgement does not match its registered task");
  }
  return { ...state, activeWorker: { ...worker, taskId: registered.taskId } };
}

function assertNativeWorkerFlowMutation(
  database: DataSource,
  flow: ManagedTaskFlowRecord,
  controllerId: string,
  grant: ManagedTaskFlowNativeWorkerGrant,
): void {
  if (
    !Number.isSafeInteger(grant.generation) ||
    grant.generation < 1 ||
    !grant.childSessionKey ||
    !grant.runId ||
    !grant.taskId
  ) {
    throw new Error("Worker flow mutation lacks exact native generation facts");
  }
  const state = flow.stateJson;
  const source = state && typeof state === "object" && !Array.isArray(state) ? state : undefined;
  const matchesWorker = (value: ManagedTaskJson | undefined) =>
    matchesManagedAssignment(grant, value, "observe");
  if (
    !source ||
    !matchesWorker(source.activeWorker) ||
    flow.status !== "running" ||
    flow.cancelRequestedAt != null
  ) {
    throw new Error("Worker flow mutation no longer targets its claimed active run");
  }
  const native = selectManagedNativeTask(scopedRuns(database, flow.ownerKey, controllerId), grant);
  if (
    !native ||
    native.observationSource !== "native-subagent" ||
    native.label !== `plugin:${controllerId.replace(/\/v1$/, "")}` ||
    native.requesterSessionKey !== flow.ownerKey ||
    native.parentFlowId !== flow.flowId ||
    native.status !== "running"
  ) {
    throw new Error("Worker flow mutation native run generation has retired");
  }
}

function capacitySnapshot(
  database: DataSource,
  controllerId: string,
  ownerSessionKeys: string[],
  requiredOwner: string,
): ManagedTaskCapacitySnapshot | undefined {
  if (
    !Array.isArray(ownerSessionKeys) ||
    ownerSessionKeys.length < 1 ||
    ownerSessionKeys.length > 64 ||
    new Set(ownerSessionKeys).size !== ownerSessionKeys.length
  ) {
    throw new Error("Capacity snapshot requires 1–64 unique canonical owners");
  }
  const owners = Array.from(ownerSessionKeys, (key) =>
    persistentOwner(key, "Capacity owner key"),
  ).toSorted();
  // Missing ownership is a snapshot conflict on reserve and a rejected observation on read.
  if (!owners.includes(requiredOwner)) {
    return undefined;
  }
  const rows = executeSqliteQuerySync(
    database.db,
    getNodeSqliteKysely<Database>(database.db)
      .selectFrom("flow_runs")
      .selectAll()
      .where("controller_id", "=", controllerId)
      .where("sync_mode", "=", "managed")
      .where("owner_key", "in", owners)
      .where("status", "not in", ["succeeded", "failed", "cancelled", "lost"])
      .orderBy("owner_key", "asc")
      .orderBy("flow_id", "asc")
      .limit(4097),
  ).rows;
  if (rows.length > 4096) {
    throw new Error("Capacity snapshot exceeds its admitted bound");
  }
  const flows = rows.map(decodeFlow);
  return {
    ownerSessionKeys: owners,
    flows,
    snapshot: flows.map(({ flowId, ownerKey, revision }) => ({ flowId, ownerKey, revision })),
  };
}
function selectFlow(database: DataSource, ownerKey: string, controllerId: string, flowId: string) {
  return executeSqliteQuerySync(
    database.db,
    getNodeSqliteKysely<Database>(database.db)
      .selectFrom("flow_runs")
      .selectAll()
      .where("owner_key", "=", ownerKey)
      .where("controller_id", "=", controllerId)
      .where("sync_mode", "=", "managed")
      .where("flow_id", "=", flowId),
  ).rows[0];
}

function executeManagedTaskFlowReadCommand<Key extends keyof ManagedTaskFlowReadOperations>(
  database: DataSource,
  command: { type: Key; input: ManagedTaskFlowReadOperations[Key]["input"] },
): ManagedTaskFlowReadOperations[Key]["output"];
function executeManagedTaskFlowReadCommand(
  database: DataSource,
  command: SqliteWorkerCommand<ManagedTaskFlowReadOperations>,
): ManagedTaskFlowReadOperations[keyof ManagedTaskFlowReadOperations]["output"] {
  assertWorker();
  if (!isRecord(command.input)) {
    throw new Error("Managed task read requires an input record");
  }
  const ownerKey = persistentOwner(command.input.ownerKey, "Flow owner key");
  assertSQLite(database.db);
  const kysely = getNodeSqliteKysely<Database>(database.db);
  switch (command.type) {
    case "tasks.managedFlows.capacitySnapshot": {
      const snapshot = capacitySnapshot(
        database,
        required(command.input.controllerId, "Flow controller ID"),
        command.input.ownerSessionKeys,
        ownerKey,
      );
      if (!snapshot) {
        throw new Error("Capacity snapshot requires the requesting owner");
      }
      return snapshot;
    }
    case "tasks.managedFlows.get": {
      const controllerId = required(command.input.controllerId, "Flow controller ID");
      const flowId = required(command.input.flowId, "Flow ID");
      const read = () => {
        const row = selectFlow(database, ownerKey, controllerId, flowId);
        return row ? decodeFlow(row) : undefined;
      };
      const scope = command.input.reportScope;
      if (scope === undefined) {
        return read();
      }
      // A report must observe its assignment and its live subagent in one snapshot.
      return runSqliteReadSnapshotSync(database.db, () => {
        const flow = read();
        if (!flow || flow.revision !== scope.expectedRevision) {
          return undefined;
        }
        assertNativeWorkerFlowMutation(database, flow, controllerId, scope.worker);
        return flow;
      });
    }
    case "tasks.managedFlows.list":
      return executeSqliteQuerySync(
        database.db,
        kysely
          .selectFrom("flow_runs")
          .selectAll()
          .where("owner_key", "=", ownerKey)
          .where("controller_id", "=", required(command.input.controllerId, "Flow controller ID"))
          .where("sync_mode", "=", "managed")
          .orderBy("updated_at", "desc")
          .orderBy("flow_id", "asc"),
      ).rows.map(decodeFlow);
    case "tasks.runs.get":
    case "tasks.runs.list": {
      if (!Object.is(command.input.legacyOwnerObservation, false)) {
        throw new Error("Unscoped legacy task reads are disabled");
      }
      const controllerId = required(command.input.controllerId, "Flow controller ID");
      const id =
        command.type === "tasks.runs.get" ? required(command.input.taskId, "Task ID") : undefined;
      const runs = runSqliteReadSnapshotSync(database.db, () =>
        scopedRuns(database, ownerKey, controllerId),
      );
      if (command.type === "tasks.runs.list") {
        return runs;
      }
      return runs.find((task) => task.id === id);
    }
  }
  throw new Error("Unsupported managed task-flow read command");
}

function executeManagedTaskFlowWriteCommand<Key extends keyof ManagedTaskFlowWriteOperations>(
  command: { type: Key; input: ManagedTaskFlowWriteOperations[Key]["input"] },
  context: WorkerWriteOperationContext,
): ManagedTaskFlowWriteOperations[Key]["output"];
function executeManagedTaskFlowWriteCommand(
  command: SqliteWorkerCommand<ManagedTaskFlowWriteOperations>,
  context: WorkerWriteOperationContext,
): ManagedTaskFlowWriteOperations[keyof ManagedTaskFlowWriteOperations]["output"] {
  assertWorker();
  const input = command.input;
  const ownerKey = persistentOwner(input.ownerKey, "Flow owner key");
  const controllerId = required(input.controllerId, "Flow controller ID");
  const updatedAt = integer(input.updatedAt ?? Date.now(), "Flow update timestamp");
  return context.write<
    ManagedTaskFlowWriteOperations[keyof ManagedTaskFlowWriteOperations]["output"]
  >(
    (database) => {
      assertSQLite(database.db);
      requestSqliteWorkerOperationAdmission({ stage: "transaction", facts: undefined });
      const kysely = getNodeSqliteKysely<Database>(database.db);
      if (command.type === "tasks.managedFlows.create") {
        const fields = command.input;
        const status = managedTaskFlowStatuses.find(
          (value) => value === (fields.status ?? "queued"),
        );
        const notifyPolicy = (["done_only", "state_changes", "silent"] as const).find(
          (value) => value === (fields.notifyPolicy ?? "done_only"),
        );
        if (!status || !notifyPolicy) {
          throw new Error("Invalid managed task-flow creation state");
        }
        let deliveryFlowId: string | undefined;
        if (fields.delivery !== undefined) {
          const { deliveryId, payloadSha256 } = fields.delivery;
          if (
            fields.dedupe !== undefined ||
            typeof deliveryId !== "string" ||
            typeof payloadSha256 !== "string" ||
            deliveryId.length > 2048 ||
            !/^[a-f0-9]{64}$/.test(payloadSha256)
          ) {
            throw new Error("Invalid managed task delivery identity");
          }
          const key = createHash("sha256")
            .update(JSON.stringify([ownerKey, controllerId, required(deliveryId, "Delivery ID")]))
            .digest("base64url");
          const prefix = `tf1.${key}.`;
          deliveryFlowId = prefix + Buffer.from(payloadSha256, "hex").toString("base64url");
          const prior = executeSqliteQuerySync(
            database.db,
            kysely
              .selectFrom("flow_runs")
              .selectAll()
              .where("flow_id", ">=", prefix)
              .where("flow_id", "<", prefix + "~")
              .limit(2),
          ).rows;
          if (prior.length) {
            const existing = prior[0];
            if (
              prior.length !== 1 ||
              !existing ||
              existing.flow_id !== deliveryFlowId ||
              existing.owner_key !== ownerKey ||
              existing.controller_id !== controllerId ||
              existing.sync_mode !== "managed"
            ) {
              throw new Error("Managed task delivery identity conflict");
            }
            const retained = decodeFlow(existing);
            requestSqliteWorkerOperationAdmission({ stage: "commit", facts: undefined });
            return { ...retained, deduplicated: true };
          }
        }
        if (fields.dedupe) {
          const identity = fields.stateJson;
          const keys = fields.dedupe.stateFields;
          if (
            !identity ||
            typeof identity !== "object" ||
            Array.isArray(identity) ||
            keys.length === 0 ||
            keys.length > 8 ||
            new Set(keys).size !== keys.length ||
            keys.some(
              (key) =>
                !Object.hasOwn(identity, key) ||
                key.length === 0 ||
                key.length > 128 ||
                !["string", "number", "boolean"].includes(typeof identity[key]),
            )
          ) {
            throw new Error("Managed flow deduplication requires bounded primitive state identity");
          }
          const existing = executeSqliteQuerySync(
            database.db,
            kysely
              .selectFrom("flow_runs")
              .selectAll()
              .where("owner_key", "=", ownerKey)
              .where("controller_id", "=", controllerId)
              .where("sync_mode", "=", "managed")
              .where("status", "not in", ["succeeded", "failed", "cancelled", "lost"])
              .orderBy("updated_at", "desc")
              .orderBy("flow_id", "asc")
              .limit(4097),
          ).rows;
          if (existing.length > 4096) {
            throw new Error("Managed flow deduplication exceeds its admitted bound");
          }
          const matching = existing.map(decodeFlow).find((flow) => {
            const state = flow.stateJson;
            return (
              state !== null &&
              typeof state === "object" &&
              !Array.isArray(state) &&
              keys.every((key) => Object.hasOwn(state, key) && state[key] === identity[key])
            );
          });
          if (matching) {
            requestSqliteWorkerOperationAdmission({ stage: "commit", facts: undefined });
            return { ...matching, deduplicated: true };
          }
        }
        const row: Insertable<DB["flow_runs"]> = {
          flow_id: deliveryFlowId ?? randomUUID(),
          shape: null,
          sync_mode: "managed",
          owner_key: ownerKey,
          requester_origin_json: null,
          controller_id: required(fields.controllerId, "Flow controller ID"),
          revision: 0,
          status,
          notify_policy: notifyPolicy,
          goal: required(fields.goal.trim(), "Flow goal"),
          current_step: fields.currentStep ?? null,
          blocked_task_id: fields.blockedTaskId ?? null,
          blocked_summary: fields.blockedSummary ?? null,
          state_json: fields.stateJson === undefined ? null : encodeJson(fields.stateJson),
          wait_json: fields.waitJson === undefined ? null : encodeJson(fields.waitJson),
          cancel_requested_at: null,
          created_at: integer(fields.createdAt ?? updatedAt, "Flow creation timestamp"),
          updated_at: updatedAt,
          ended_at: fields.endedAt == null ? null : integer(fields.endedAt, "Flow end timestamp"),
        };
        executeSqliteQuerySync(database.db, kysely.insertInto("flow_runs").values(row));
        const created = selectFlow(database, ownerKey, controllerId, row.flow_id);
        if (!created) {
          throw new Error("Created managed task flow was not retained");
        }
        const flow = decodeFlow(created);
        deferSqliteWorkerCommitReceipt(database.db, {
          type: command.type,
          ownerKey,
          controllerId,
          flowId: flow.flowId,
          revision: flow.revision,
          applied: true,
        });
        requestSqliteWorkerOperationAdmission({ stage: "commit", facts: undefined });
        return flow;
      }
      const fields = command.input;
      const flowId = required(fields.flowId, "Flow ID");
      const expectedRevision = integer(fields.expectedRevision, "Expected flow revision");
      const currentRow = selectFlow(database, ownerKey, controllerId, flowId);
      if (!currentRow) {
        requestSqliteWorkerOperationAdmission({ stage: "commit", facts: undefined });
        return { applied: false, code: "not_found" };
      }
      const current = decodeFlow(currentRow);
      if (current.revision !== expectedRevision) {
        requestSqliteWorkerOperationAdmission({ stage: "commit", facts: undefined });
        if (command.type === "tasks.managedFlows.mutate" && command.input.nativeWorkerGrant) {
          return { applied: false, code: "revision_conflict" };
        }
        return { applied: false, code: "revision_conflict", current };
      }
      if (command.type === "tasks.managedFlows.mutate" && command.input.nativeWorkerGrant) {
        assertNativeWorkerFlowMutation(
          database,
          current,
          controllerId,
          command.input.nativeWorkerGrant,
        );
      }
      if (command.type === "tasks.managedFlows.reserve") {
        const captured = command.input.capacitySnapshot;
        const fresh = capacitySnapshot(database, controllerId, captured.ownerSessionKeys, ownerKey);
        if (!fresh || JSON.stringify(fresh.snapshot) !== JSON.stringify(captured.snapshot)) {
          requestSqliteWorkerOperationAdmission({ stage: "commit", facts: undefined });
          return { applied: false, code: "capacity_snapshot_conflict", current };
        }
      }
      const patch: Updateable<DB["flow_runs"]> = {
        revision: integer(expectedRevision + 1, "Next flow revision"),
        updated_at: updatedAt,
        ...(fields.currentStep === undefined ? {} : { current_step: fields.currentStep }),
        ...(fields.stateJson === undefined
          ? {}
          : {
              state_json: encodeJson(
                command.type === "tasks.managedFlows.mutate" &&
                  fields.mutation === "resume" &&
                  fields.status === "running"
                  ? preserveRegisteredTaskId(database, current, controllerId, fields.stateJson)
                  : fields.stateJson,
              ),
            }),
      };
      if (["succeeded", "failed", "cancelled", "lost"].includes(current.status)) {
        requestSqliteWorkerOperationAdmission({ stage: "commit", facts: undefined });
        return { applied: false, code: "terminal_state", current };
      }
      switch (fields.mutation) {
        case "resume":
          if (
            fields.status !== undefined &&
            fields.status !== "queued" &&
            fields.status !== "running"
          ) {
            throw new Error("A managed task flow can resume only queued or running");
          }
          Object.assign(patch, {
            status: fields.status ?? "queued",
            wait_json: null,
            blocked_task_id: null,
            blocked_summary: null,
            ended_at: null,
          });
          break;
        case "setWaiting":
          Object.assign(patch, {
            status:
              fields.blockedTaskId?.trim() || fields.blockedSummary?.trim() ? "blocked" : "waiting",
            ended_at: null,
            ...(fields.waitJson === undefined ? {} : { wait_json: encodeJson(fields.waitJson) }),
            blocked_task_id: fields.blockedTaskId?.trim() || null,
            blocked_summary: fields.blockedSummary?.trim() || null,
          });
          break;
        case "finish":
        case "fail":
          Object.assign(patch, {
            status: fields.mutation === "finish" ? "succeeded" : "failed",
            wait_json: null,
            ended_at: integer(fields.endedAt ?? updatedAt, "Flow end timestamp"),
            blocked_task_id:
              fields.mutation === "finish"
                ? null
                : fields.blockedTaskId === undefined
                  ? currentRow.blocked_task_id
                  : fields.blockedTaskId,
            blocked_summary:
              fields.mutation === "finish"
                ? null
                : fields.blockedSummary === undefined
                  ? currentRow.blocked_summary
                  : fields.blockedSummary,
          });
          break;
        default:
          throw new Error("Invalid managed task-flow mutation");
      }
      executeSqliteQuerySync(
        database.db,
        kysely
          .updateTable("flow_runs")
          .set(patch)
          .where("flow_id", "=", flowId)
          .where("owner_key", "=", ownerKey)
          .where("controller_id", "=", controllerId)
          .where("sync_mode", "=", "managed")
          .where("revision", "=", expectedRevision),
      );
      const updated = selectFlow(database, ownerKey, controllerId, flowId);
      if (!updated || updated.revision !== expectedRevision + 1) {
        throw new Error("Managed task-flow revision did not advance atomically");
      }
      const flow = decodeFlow(updated);
      deferSqliteWorkerCommitReceipt(database.db, {
        type: command.type,
        ownerKey,
        controllerId,
        flowId: flow.flowId,
        revision: flow.revision,
        applied: true,
      });
      requestSqliteWorkerOperationAdmission({ stage: "commit", facts: undefined });
      return { applied: true, flow };
    },
    { operationLabel: command.type },
  );
}

export const managedTaskReadOperations = {
  "managedTasks.capacitySnapshot": (
    input: ManagedTaskFlowReadOperations["tasks.managedFlows.capacitySnapshot"]["input"],
    db: EngineConnection,
  ) => ({
    type: "managedTasks.capacitySnapshot" as const,
    value: executeManagedTaskFlowReadCommand(
      { db },
      { type: "tasks.managedFlows.capacitySnapshot", input },
    ),
  }),
  "managedTasks.observeReport": (
    input: ManagedTaskFlowReadOperations["tasks.managedFlows.get"]["input"],
    db: EngineConnection,
  ) => {
    if (!input.reportScope) {
      throw new Error("Managed report observation requires a native assignment");
    }
    return {
      type: "managedTasks.observeReport" as const,
      value: executeManagedTaskFlowReadCommand({ db }, { type: "tasks.managedFlows.get", input }),
    };
  },
  "managedTasks.get": (
    input: ManagedTaskFlowReadOperations["tasks.managedFlows.get"]["input"],
    db: EngineConnection,
  ) => ({
    type: "managedTasks.get" as const,
    value: executeManagedTaskFlowReadCommand({ db }, { type: "tasks.managedFlows.get", input }),
  }),
  "managedTasks.list": (
    input: ManagedTaskFlowReadOperations["tasks.managedFlows.list"]["input"],
    db: EngineConnection,
  ) => ({
    type: "managedTasks.list" as const,
    value: executeManagedTaskFlowReadCommand({ db }, { type: "tasks.managedFlows.list", input }),
  }),
  "managedTasks.getRun": (
    input: ManagedTaskFlowReadOperations["tasks.runs.get"]["input"],
    db: EngineConnection,
  ) => ({
    type: "managedTasks.getRun" as const,
    value: executeManagedTaskFlowReadCommand({ db }, { type: "tasks.runs.get", input }),
  }),
  "managedTasks.listRuns": (
    input: ManagedTaskFlowReadOperations["tasks.runs.list"]["input"],
    db: EngineConnection,
  ) => ({
    type: "managedTasks.listRuns" as const,
    value: executeManagedTaskFlowReadCommand({ db }, { type: "tasks.runs.list", input }),
  }),
};
export const managedTaskWriteOperations = {
  "managedTasks.create": (
    input: ManagedTaskFlowWriteOperations["tasks.managedFlows.create"]["input"],
    context: WorkerWriteOperationContext,
  ) => executeManagedTaskFlowWriteCommand({ type: "tasks.managedFlows.create", input }, context),
  "managedTasks.mutate": (
    input: ManagedTaskFlowWriteOperations["tasks.managedFlows.mutate"]["input"],
    context: WorkerWriteOperationContext,
  ) => executeManagedTaskFlowWriteCommand({ type: "tasks.managedFlows.mutate", input }, context),
  "managedTasks.reserve": (
    input: ManagedTaskFlowWriteOperations["tasks.managedFlows.reserve"]["input"],
    context: WorkerWriteOperationContext,
  ) => executeManagedTaskFlowWriteCommand({ type: "tasks.managedFlows.reserve", input }, context),
};
