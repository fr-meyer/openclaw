// A task ID may alias a native run, but it cannot identify an attempt by itself.
// These proofs are local to an already admitted owner and its transaction.
// They confer no right to access a chat, write a transcript or issue a command.
import { asOptionalRecord } from "@openclaw/normalization-core/record-coerce";

type Receipt = { runId?: string; sessionKey?: string };
type Target = {
  ownerKey?: string;
  childSessionKey?: string;
  runId?: string;
  taskId?: string;
  generation?: number;
};
type Task = {
  runId?: string;
  childSessionKey?: string;
  id: string;
  generation?: number;
  parentFlowId?: string;
  observationSource?: string;
};

function canonical(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.trim() === value;
}
function validGeneration(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 1;
}

export function matchesManagedRunReceipt(
  expected: Receipt | undefined,
  receipt: Receipt | undefined,
): boolean {
  return (
    canonical(expected?.runId) &&
    canonical(expected.sessionKey) &&
    expected.runId === receipt?.runId &&
    expected.sessionKey === receipt.sessionKey
  );
}

export function matchesManagedKillTarget(expected: Target, observed: Target): boolean {
  return (
    canonical(expected.ownerKey) &&
    canonical(expected.taskId) &&
    validGeneration(expected.generation) &&
    expected.ownerKey === observed.ownerKey &&
    expected.taskId === observed.taskId &&
    expected.generation === observed.generation &&
    matchesManagedRunReceipt(
      { runId: expected.runId, sessionKey: expected.childSessionKey },
      { runId: observed.runId, sessionKey: observed.childSessionKey },
    )
  );
}

/** Avoid choosing between duplicate postimages, even when one has the right generation. */
export function selectManagedRegistration<T extends { run_id: string }>(
  rows: readonly T[],
  runId: string,
): T | undefined {
  if (!canonical(runId)) {
    return undefined;
  }
  const candidates = rows.filter((row) => row.run_id === runId);
  return candidates.length === 1 ? candidates[0] : undefined;
}

/** The controller may be between acknowledging a run and attaching its task.
 * A missing ID is tolerated only for the read used to check a separate native row.
 * An actual kill always requires both durable references to agree in full.
 */
export function matchesManagedAssignment(
  target: Target,
  value: unknown,
  purpose: "kill" | "observe",
): boolean {
  const worker = asOptionalRecord(value);
  return (
    canonical(target.childSessionKey) &&
    canonical(target.taskId) &&
    canonical(target.runId) &&
    validGeneration(target.generation) &&
    worker?.sessionKey === target.childSessionKey &&
    worker.runId === target.runId &&
    worker.nativeGeneration === target.generation &&
    (worker.taskId === target.taskId || (purpose === "observe" && worker.taskId == null))
  );
}

export function matchesManagedParent(
  task: Task,
  parent: { child: string; generation: number; flowId: string; taskId?: string },
  previousFlowId?: string,
): boolean {
  return (
    validGeneration(parent.generation) &&
    task.generation === parent.generation &&
    task.childSessionKey === parent.child &&
    (parent.taskId === undefined || task.id === parent.taskId) &&
    (previousFlowId === undefined || previousFlowId === parent.flowId)
  );
}

type Worker = {
  taskId?: unknown;
  runId?: unknown;
  sessionKey?: unknown;
  nativeGeneration?: unknown;
};
export function isManagedLaunchRegistration(worker: Worker): boolean {
  return (
    typeof worker.taskId === "string" &&
    worker.taskId === worker.runId &&
    typeof worker.nativeGeneration === "number"
  );
}

/** Recover the native task ID only for an intact prelaunch reservation. */
export function matchesManagedLaunchAcknowledgment(
  registered: Worker,
  acknowledged: Worker,
  flowId: string,
  tasks: readonly Task[],
): boolean {
  return (
    canonical(registered.sessionKey) &&
    canonical(registered.runId) &&
    validGeneration(registered.nativeGeneration) &&
    acknowledged.sessionKey === registered.sessionKey &&
    acknowledged.runId === registered.runId &&
    acknowledged.nativeGeneration === registered.nativeGeneration &&
    tasks.some(
      (task) =>
        task.observationSource === "native-subagent" &&
        task.parentFlowId === flowId &&
        task.id === registered.taskId &&
        task.runId === registered.runId &&
        task.childSessionKey === registered.sessionKey &&
        task.generation === registered.nativeGeneration,
    )
  );
}

/** Reject ambiguity before checking the label and current execution status. */
export function selectManagedNativeTask<T extends Task>(
  tasks: readonly T[],
  target: Target,
): T | undefined {
  const matches = tasks.filter((task) => task.runId === target.runId);
  const task = matches[0];
  if (
    matches.length !== 1 ||
    !task ||
    !validGeneration(target.generation) ||
    task.generation !== target.generation ||
    task.id !== target.taskId ||
    !matchesManagedRunReceipt(
      { runId: target.runId, sessionKey: target.childSessionKey },
      { runId: task.runId, sessionKey: task.childSessionKey },
    )
  ) {
    return undefined;
  }
  return task;
}

/** Snapshot the requested run before handing the operation to an asynchronous recorder. */
export function captureManagedWebhookRun(input: {
  runId?: string;
  runtime: string;
  task: string;
  childSessionKey?: string;
}) {
  const { runId, runtime, task, childSessionKey } = input;
  if (!canonical(runId)) {
    return undefined;
  }
  return {
    runId,
    matches(row: { runId?: string; runtime: string; task: string; childSessionKey?: string }) {
      return (
        row.runId === runId &&
        row.runtime === runtime &&
        row.task === task &&
        (childSessionKey === undefined || row.childSessionKey === childSessionKey)
      );
    },
  };
}
