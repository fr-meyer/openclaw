import { AsyncLocalStorage } from "node:async_hooks";
import { isAgentRunDirectAbortReason } from "../agents/run-termination.js";
import { resolveGlobalSingleton } from "../shared/global-singleton.js";
import { createAbortError } from "./abort-signal.js";
import { getAgentRunContext } from "./agent-run-registry.js";

export type ExecRequestIdentity = {
  runId?: string;
  sessionKey?: string;
  sessionId?: string;
  agentId?: string;
  /** Opaque identity of the real native Gateway registry, never JSON. */
  gatewayIdentity?: object;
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
  readonly pendingSources: Set<Promise<void>>;
  readonly requiredResults: Set<ExecRequiredResult>;
  readonly resultCollectors: Set<object>;
  cleanupUncertain: boolean;
  toolCeiling?: readonly string[];
};

/** A collection obligation, not a process deadline or a diagnostic liveness lease. */
export type ExecRequiredResult = {
  sessionId?: string;
  readonly pending: boolean;
  readonly disposition: "pending" | "collected" | "abandoned";
  readonly collector: object;
  readonly handedOff: boolean;
  readonly running: boolean;
  markProcessSettled: () => void;
  onDisposition?: () => void;
  assertCurrent: () => void;
  markHandedOff: () => void;
  collect: () => void;
  abandon: () => void;
};

// Uncollected terminal metadata must remain recoverable without unbounded retention.
const MAX_REQUIRED_EXEC_RESULTS = 50;

function notifyPhysicalWait() {
  for (const observe of physicalWaitObservers) {
    observe();
  }
}
export function observeExecResultPhysicalWait() {
  const owners = state.context.getStore()?.owners ?? [];
  const observation: {
    onChange: ((pending: boolean) => void) | undefined;
    readonly pending: boolean;
    dispose: () => boolean;
  } = {
    onChange: undefined,
    get pending() {
      return owners.some((owner) =>
        [...owner.requiredResults].some((result) => result.pending && result.running),
      );
    },
    dispose: () => physicalWaitObservers.delete(update),
  };
  const update = () => observation.onChange?.(observation.pending);
  physicalWaitObservers.add(update);
  return observation;
}

type ExecRequestTurn = {
  identity: ExecRequestIdentity;
  owners: readonly ExecRequestOwner[];
};

const state = resolveGlobalSingleton(Symbol.for("openclaw.execRequestContext"), () => ({
  context: new AsyncLocalStorage<ExecRequestTurn>(),
  turns: new Set<ExecRequestTurn>(),
  toolCeiling: new AsyncLocalStorage<() => readonly string[] | undefined>(),
  inheritedOwners: new AsyncLocalStorage<readonly ExecRequestOwner[] | undefined>(),
  actor: new AsyncLocalStorage<{ identity: Readonly<ExecRequestIdentity> } | undefined>(),
  gateways: new WeakMap<object, object>(),
  physicalWaitObservers: new Set<() => void>(),
  requiredResults: new Set<ExecRequiredResult>(),
}));
const physicalWaitObservers = state.physicalWaitObservers;
const toolCeiling = state.toolCeiling;
export function withExecSourceToolCeiling<T>(
  read: () => readonly string[] | undefined,
  run: () => T,
): T {
  const names = read();
  for (const owner of state.context.getStore()?.owners ?? []) {
    owner.toolCeiling = names ? Object.freeze([...names]) : undefined;
  }
  return toolCeiling.run(read, run);
}
export function readExecSourceToolCeiling(
  owners?: readonly ExecRequestOwner[],
): readonly string[] | undefined {
  const current = toolCeiling.getStore()?.();
  const ceilings = (owners ?? state.context.getStore()?.owners ?? [])
    .map((owner) => owner.toolCeiling)
    .filter((names): names is readonly string[] => names !== undefined);
  const sets = [...(current ? [current] : []), ...ceilings];
  const firstSet = sets[0];
  return firstSet
    ? firstSet.filter((name) => sets.every((names) => names.includes(name)))
    : undefined;
}

const inheritedOwners = state.inheritedOwners;
export function withInheritedExecRequestOwners<T>(value: object, run: () => T): T {
  return inheritedOwners.run(readExecRequestOwners(value), run);
}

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
    pendingSources: new Set(),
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
  let running = true;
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
    notifyPhysicalWait();
    result.onDisposition?.();
  };
  const result: ExecRequiredResult = {
    collector,
    get running() {
      return running;
    },
    markProcessSettled: () => {
      running = false;
      notifyPhysicalWait();
    },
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
  notifyPhysicalWait();
  return result;
}

function execRequestMatches(owner: ExecRequestOwner, target: ExecRequestIdentity): boolean {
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
          if (
            owner.identity.gatewayIdentity &&
            owner.identity.gatewayIdentity !== target.gatewayIdentity
          ) {
            return false;
          }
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

/** Invoked only at the real accepted native session adoption callback. */
export function adoptCurrentExecRequestSession(runId: string, sessionId: string): void {
  const current = state.context.getStore();
  if (current?.identity.runId === runId && current.identity.sessionId) {
    adoptExecRequestSession({ runId, previousSessionId: current.identity.sessionId, sessionId });
  }
}

/** Only the accepted session binding or compaction owner updates request identity. */
function adoptExecRequestSession(params: {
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

/** The real per-instance native controller map is the host-only namespace. */
export function execRequestGatewayIdentity(controllers: object): object {
  let token = state.gateways.get(controllers);
  if (!token) {
    token = Object.freeze({});
    state.gateways.set(controllers, token);
  }
  return token;
}
export function currentExecRequestGatewayIdentity(): object | undefined {
  return state.actor.getStore()?.identity.gatewayIdentity;
}

/** Trusted gateway entry only: actor facts come from its registered abort owner. */
export function withExecRequestActor<T>(
  identity: ExecRequestIdentity | undefined,
  run: () => T,
): T {
  const actor = identity ? { identity: Object.freeze({ ...identity }) } : undefined;
  return state.actor.run(actor, run);
}

/** Only the accepted native session binding may advance the authenticated actor's SID. */
export function adoptExecRequestActorSession(params: {
  runId: string;
  sessionKey: string;
  previousSessionId: string;
  sessionId: string;
}): void {
  const actor = state.actor.getStore();
  if (
    actor?.identity.runId !== params.runId ||
    actor.identity.sessionKey !== params.sessionKey ||
    actor.identity.sessionId !== params.previousSessionId
  ) {
    return;
  }
  actor.identity = Object.freeze({ ...actor.identity, sessionId: params.sessionId });
}

/** Retains authenticated Stop routing through the actual source lifecycle, not caller return. */
export function retainExecRequestSource(
  owners: readonly ExecRequestOwner[] | undefined,
  settled: Promise<void>,
): void {
  for (const owner of owners ?? []) {
    owner.pendingSources.add(settled);
    void settled.then(
      () => owner.pendingSources.delete(settled),
      () => owner.pendingSources.delete(settled),
    );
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
  const runFacts = params.identity.runId ? getAgentRunContext(params.identity.runId) : undefined;
  const baseIdentity = sameTurn?.identity ?? {
    ...params.identity,
    controlUiVisible: runFacts?.isControlUiVisible ?? params.identity.controlUiVisible,
    turnKind: params.identity.turnKind,
  };
  const actor = state.actor.getStore()?.identity;
  const actorIsCurrent =
    actor?.runId === params.identity.runId &&
    (!actor?.sessionId || actor.sessionId === params.identity.sessionId) &&
    (!actor?.agentId || actor.agentId === params.identity.agentId);
  if (actor?.runId === params.identity.runId && !actorIsCurrent) {
    throw new Error("Authenticated exec request actor target generation changed");
  }
  const identity: ExecRequestIdentity =
    actor && actorIsCurrent
      ? {
          ...baseIdentity,
          gatewayIdentity: actor.gatewayIdentity,
          ownerConnId: actor.ownerConnId,
          ownerDeviceId: actor.ownerDeviceId,
          controlUiVisible:
            actor.controlUiVisible === false || baseIdentity.controlUiVisible === false
              ? false
              : (actor.controlUiVisible ?? baseIdentity.controlUiVisible),
          turnKind:
            actor.turnKind === "btw" || baseIdentity.turnKind === "btw"
              ? "btw"
              : (actor.turnKind ?? baseIdentity.turnKind),
        }
      : baseIdentity;
  const inherited = params.owners ?? sameTurn?.owners ?? inheritedOwners.getStore();
  const owners = inherited?.length ? inherited : [createExecRequestOwner(identity)];
  for (const owner of owners) {
    owner.signal.throwIfAborted();
    if (params.identity.runId) {
      owner.turnRunIds.add(params.identity.runId);
    }
  }
  const turn = { identity, owners };
  const retireAfterOwnedSettlement = () => {
    const pending = [
      ...new Set(owners.flatMap((owner) => [...owner.pendingProcesses, ...owner.pendingSources])),
    ];
    if (pending.length) {
      void Promise.allSettled(pending).then(retireAfterOwnedSettlement);
      return;
    }
    state.turns.delete(turn);
    params.abortSignal?.removeEventListener("abort", stop);
  };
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
    return await state.context.run(turn, async () => {
      const result = await run();
      // Final native generation barrier also covers skipped/silent/early-terminal
      // prompt paths, which need not execute the provider preparation hook.
      const pending = [...new Set(owners.flatMap((owner) => [...owner.requiredResults]))];
      if (pending.length) {
        throw new Error(
          `Required exec results have not been collected: ${pending.map((item) => item.sessionId ?? "starting").join(", ")}. Use process poll before completing the task.`,
        );
      }
      return result;
    });
  } finally {
    // Accepted cancellation joins physical cleanup before the request can settle.
    try {
      await Promise.all(
        owners.flatMap((owner) => (owner.signal.aborted ? Array.from(owner.pendingProcesses) : [])),
      );
    } finally {
      // Ordinary callers still return immediately. Retained work keeps the actual
      // Stop owner/actor/generation route alive, without joining its own source.
      retireAfterOwnedSettlement();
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
