import { AsyncLocalStorage } from "node:async_hooks";
import { isAgentRunDirectAbortReason } from "../agents/run-termination.js";
import { resolveGlobalSingleton } from "../shared/global-singleton.js";
import { createAbortError } from "./abort-signal.js";

export type ExecRequestIdentity = {
  runId?: string;
  sessionKey?: string;
  sessionId?: string;
  agentId?: string;
  ownerConnId?: string;
  ownerDeviceId?: string;
  controlUiVisible?: boolean;
  turnKind?: "main" | "btw";
};

/** Process-local ownership of ordinary commands, independent of a disposable tool call. */
export type ExecRequestOwner = {
  identity: Readonly<ExecRequestIdentity>;
  readonly turnRunIds: Set<string>;
  readonly controller: AbortController;
  readonly signal: AbortSignal;
  readonly pendingProcesses: Set<Promise<void>>;
  readonly requiredResults: Set<ExecRequiredResult>;
  readonly resultCollectors: Set<object>;
  cleanupUncertain: boolean;
};

/** A collection obligation, not a process deadline or a diagnostic liveness lease. */
export type ExecRequiredResult = {
  sessionId?: string;
  readonly pending: boolean;
  readonly disposition: "pending" | "collected" | "abandoned";
  readonly collector: object;
  readonly handedOff: boolean;
  onDisposition?: () => void;
  assertCurrent: () => void;
  markHandedOff: () => void;
  collect: () => void;
  abandon: () => void;
};

// Uncollected terminal metadata must remain recoverable without unbounded retention.
const MAX_REQUIRED_EXEC_RESULTS = 50;

type ExecRequestTurn = {
  identity: ExecRequestIdentity;
  owners: readonly ExecRequestOwner[];
};

const state = resolveGlobalSingleton(Symbol.for("openclaw.execRequestContext"), () => ({
  context: new AsyncLocalStorage<ExecRequestTurn>(),
  turns: new Set<ExecRequestTurn>(),
  requiredResults: new Set<ExecRequiredResult>(),
}));
const EVENT_OWNERS = Symbol.for("openclaw.execRequestEventOwners");
type OwnedEvent = { [EVENT_OWNERS]?: readonly ExecRequestOwner[] };

function createExecRequestOwner(identity: ExecRequestIdentity): ExecRequestOwner {
  const controller = new AbortController();
  return {
    identity: Object.freeze({ ...identity }),
    turnRunIds: new Set(identity.runId ? [identity.runId] : []),
    controller,
    signal: controller.signal,
    pendingProcesses: new Set(),
    requiredResults: new Set(),
    resultCollectors: new Set(),
    cleanupUncertain: false,
  };
}

export function cancelExecRequestOwners(owners: readonly ExecRequestOwner[]): void {
  for (const owner of owners) {
    if (!owner.controller.signal.aborted) {
      const reason = createAbortError("The request that owns this command was stopped");
      owner.controller.abort(reason);
    }
    for (const result of owner.requiredResults) {
      result.abandon();
    }
  }
}

/** Install only around a native prompt whose terminal boundary checks collection. */
export function registerExecResultCollector(enabled = true) {
  const owners = enabled ? (state.context.getStore()?.owners ?? []) : [];
  const collector = {};
  for (const owner of owners) {
    owner.signal.throwIfAborted();
    owner.resultCollectors.add(collector);
  }
  const pending = () => [...new Set(owners.flatMap((owner) => [...owner.requiredResults]))];
  return {
    pending,
    assertCollected: () => {
      const results = pending();
      if (results.length > 0) {
        throw new Error(
          `Required exec results have not been collected: ${results.map((result) => result.sessionId ?? "starting").join(", ")}. Use process poll before completing the task.`,
        );
      }
    },
    close: () => {
      for (const owner of owners) {
        owner.resultCollectors.delete(collector);
      }
      // Failed/disposed foreground invocations have no durably delivered handle.
      // A yielded result belongs to its admitted continuation, not this prompt.
      for (const result of pending()) {
        if (result.collector === collector && !result.handedOff) {
          result.abandon();
        }
      }
    },
  };
}

function findExecResultCollector(
  owners: readonly ExecRequestOwner[] | undefined,
): object | undefined {
  const currentOwners = owners ?? [];
  const firstOwner = currentOwners[0];
  if (!firstOwner || currentOwners.some((owner) => owner.signal.aborted)) {
    return undefined;
  }
  return [...firstOwner.resultCollectors].find((collector) =>
    currentOwners.every((owner) => owner.resultCollectors.has(collector)),
  );
}

export function canCollectExecResults(owners: readonly ExecRequestOwner[] | undefined): boolean {
  return findExecResultCollector(owners) !== undefined;
}

/** Reserve before launch, rechecking the exact request owners after approval awaits. */
export function reserveExecRequiredResult(
  owners: readonly ExecRequestOwner[] | undefined,
): ExecRequiredResult {
  const collector = findExecResultCollector(owners);
  if (!collector) {
    throw new Error(
      "Deadline-free awaitResults requires a native result collector and process tool.",
    );
  }
  if (state.requiredResults.size >= MAX_REQUIRED_EXEC_RESULTS) {
    throw new Error("Collect outstanding required exec results before starting another command.");
  }
  const retainedOwners = [...(owners ?? [])];
  let disposition: ExecRequiredResult["disposition"] = "pending";
  let handedOff = false;
  const finish = (next: "collected" | "abandoned") => {
    if (disposition !== "pending") {
      return;
    }
    disposition = next;
    state.requiredResults.delete(result);
    for (const owner of retainedOwners) {
      owner.requiredResults.delete(result);
    }
    retainedOwners.length = 0;
    result.onDisposition?.();
  };
  const result: ExecRequiredResult = {
    collector,
    get pending() {
      return disposition === "pending";
    },
    get disposition() {
      return disposition;
    },
    get handedOff() {
      return handedOff;
    },
    assertCurrent: () => {
      if (
        disposition !== "pending" ||
        retainedOwners.some(
          (owner) => owner.signal.aborted || !owner.resultCollectors.has(collector),
        )
      ) {
        throw createAbortError("Required exec result collector closed before process launch");
      }
    },
    markHandedOff: () => {
      if (disposition !== "pending") {
        return;
      }
      result.assertCurrent();
      handedOff = true;
    },
    collect: () => finish("collected"),
    abandon: () => finish("abandoned"),
  };
  state.requiredResults.add(result);
  for (const owner of retainedOwners) {
    owner.requiredResults.add(result);
  }
  return result;
}

export function execRequestMatches(owner: ExecRequestOwner, target: ExecRequestIdentity): boolean {
  return (
    (target.runId === undefined || owner.turnRunIds.has(target.runId)) &&
    (target.sessionKey === undefined || owner.identity.sessionKey === target.sessionKey) &&
    (target.sessionId === undefined || owner.identity.sessionId === target.sessionId) &&
    (target.agentId === undefined || owner.identity.agentId === target.agentId)
  );
}

/** Capture at tool construction: Code Mode invokes the bound tool from a later callback. */
export function captureExecRequestOwners(
  identity: ExecRequestIdentity,
): readonly ExecRequestOwner[] | undefined {
  const turn = state.context.getStore();
  return turn &&
    turn.identity.runId === identity.runId &&
    turn.identity.sessionId === identity.sessionId
    ? turn.owners
    : undefined;
}

export function activeExecRequestOwners(
  target: ExecRequestIdentity,
  accept: (identity: ExecRequestIdentity) => boolean,
): ExecRequestOwner[] {
  return Array.from(
    new Set(
      [...state.turns].flatMap(({ identity, owners }) => {
        const active =
          (target.runId === undefined || identity.runId === target.runId) &&
          (target.sessionKey === undefined || identity.sessionKey === target.sessionKey) &&
          (target.sessionId === undefined || identity.sessionId === target.sessionId) &&
          (target.agentId === undefined || identity.agentId === target.agentId);
        const hasBoundActor = Boolean(
          identity.ownerConnId?.trim() || identity.ownerDeviceId?.trim(),
        );
        return owners.filter((owner) => {
          // An admitted current actor may stop its continuation. An unbound wake
          // inherits the request's actor and protections at its current location.
          const current = hasBoundActor ? identity : { ...owner.identity, ...identity };
          return (
            (active && accept(current)) ||
            (execRequestMatches(owner, target) && accept(owner.identity))
          );
        });
      }),
    ),
  );
}

/** Only the accepted session binding or compaction owner updates request identity. */
export function adoptExecRequestSession(params: {
  runId: string;
  previousSessionId: string;
  sessionId: string;
}): void {
  const active = state.context.getStore();
  if (
    active?.identity.runId !== params.runId ||
    active.identity.sessionId !== params.previousSessionId
  ) {
    return;
  }
  for (const turn of state.turns) {
    if (
      turn.owners === active.owners &&
      turn.identity.runId === params.runId &&
      turn.identity.sessionId === params.previousSessionId
    ) {
      turn.identity = { ...turn.identity, sessionId: params.sessionId };
    }
  }
  for (const owner of active.owners) {
    if (owner.identity.sessionId === params.previousSessionId) {
      owner.identity = Object.freeze({ ...owner.identity, sessionId: params.sessionId });
    }
  }
}

/** Native process finalization owns settlement; normal turn completion does not join it. */
export function retainExecRequestProcess(
  owners: readonly ExecRequestOwner[] | undefined,
  settlement: Promise<void>,
): void {
  if (!owners?.length) {
    return;
  }
  for (const owner of owners) {
    owner.pendingProcesses.add(settlement);
  }
  const release = () => {
    for (const owner of owners) {
      owner.pendingProcesses.delete(settlement);
    }
  };
  void settlement.then(release, release);
}

/** A continuation inherits only its selected events; ordinary human turns start fresh. */
export async function withExecRequestTurn<T>(
  params: {
    identity: ExecRequestIdentity;
    owners?: readonly ExecRequestOwner[];
    abortSignal?: AbortSignal;
  },
  run: () => Promise<T>,
): Promise<T> {
  const outer = state.context.getStore();
  const sameTurn =
    outer?.identity.runId === params.identity.runId &&
    outer?.identity.sessionId === params.identity.sessionId
      ? outer
      : undefined;
  const identity = sameTurn?.identity ?? params.identity;
  const inherited = params.owners ?? sameTurn?.owners;
  const owners = inherited?.length ? inherited : [createExecRequestOwner(identity)];
  for (const owner of owners) {
    owner.signal.throwIfAborted();
    if (params.identity.runId) {
      owner.turnRunIds.add(params.identity.runId);
    }
  }
  const turn = { identity, owners };
  const stop = () => {
    // Only the current run's explicit cancellation owner carries this marker.
    // Handler retirement and inherited event cancellation preserve other owners.
    if (isAgentRunDirectAbortReason(params.abortSignal?.reason)) {
      cancelExecRequestOwners(owners);
    }
  };
  state.turns.add(turn);
  params.abortSignal?.addEventListener("abort", stop, { once: true });
  if (params.abortSignal?.aborted) {
    stop();
  }
  try {
    return await state.context.run(turn, run);
  } finally {
    // Accepted cancellation joins physical cleanup before the request can settle.
    try {
      await Promise.all(
        owners.flatMap((owner) => (owner.signal.aborted ? Array.from(owner.pendingProcesses) : [])),
      );
    } finally {
      state.turns.delete(turn);
      params.abortSignal?.removeEventListener("abort", stop);
    }
  }
}

/** Enumerable symbol metadata survives internal option/event copies, but never JSON. */
export function withExecRequestOwners<T extends object>(
  value: T,
  owners: readonly ExecRequestOwner[] | undefined,
): T {
  return owners?.length ? { ...value, [EVENT_OWNERS]: owners } : value;
}

export function readExecRequestOwners(value: object): readonly ExecRequestOwner[] | undefined {
  // SAFETY: withExecRequestOwners is the only symbol writer; JSON input cannot carry it.
  return (value as OwnedEvent)[EVENT_OWNERS];
}

export function execRequestAbortSignal(
  owners: readonly ExecRequestOwner[] | undefined,
  signal?: AbortSignal,
): AbortSignal | undefined {
  if (!owners?.length) {
    return signal;
  }
  const signals = owners.map((owner) => owner.signal);
  return AbortSignal.any(signal ? [signal, ...signals] : signals);
}
