import { AsyncLocalStorage } from "node:async_hooks";
import {
  type ExecRequestOwner,
  readExecRequestOwners,
  withExecRequestOwners,
  withInheritedExecRequestOwners,
} from "../../infra/exec-request-context.js";
import { resolveGlobalSingleton } from "../../shared/global-singleton.js";
import type { FollowupRunnerParams } from "./followup-turn-admission.js";
import type { FollowupRun } from "./queue/types.js";
type SourceOrigin = Pick<
  FollowupRun,
  | "run"
  | "operatorAuthority"
  | "toolsAllow"
  | "disableTools"
  | "originatingChannel"
  | "originatingTo"
  | "originatingChatId"
  | "originatingAccountId"
  | "originatingThreadId"
  | "originatingReplyToId"
  | "originatingReplyToMode"
  | "originatingChatType"
  | "queuedFollowupReplyDisposition"
>;
export type ExecFollowupOutcome = "settled" | "refused" | "cancelled" | "coalesced";
export type ExecFollowupReceipt = {
  cancel: () => boolean;
  settled: Promise<ExecFollowupOutcome>;
};

// The source owns this structural contract; it must not import its native dispatcher.
// The dispatcher is checked against it while the real factory remains runner-bound.
type CapturedExecFollowupSource = {
  release: () => void;
  run: <T>(run: () => T) => T;
  enqueue: (text: string, ownerMetadata: object) => ExecFollowupReceipt;
};

export type ExecFollowupSourceContext = {
  queued: SourceOrigin;
  defaults: FollowupRunnerParams;
  sessionId: string;
  captureNative: (
    origin: ExecFollowupSourceContext,
    sessionKey: string | undefined,
    ceiling?: readonly string[],
    requestOwners?: readonly ExecRequestOwner[],
  ) => Promise<CapturedExecFollowupSource | undefined>;
};
const source = resolveGlobalSingleton(
  Symbol.for("openclaw.nativeExecFollowupSource"),
  () => new AsyncLocalStorage<ExecFollowupSourceContext>(),
);
/** Only the real admitted runner calls this after accepted session/compaction adoption. */
export function adoptExecFollowupTarget(sessionId: string): void {
  const current = source.getStore();
  if (current) {
    current.sessionId = sessionId;
  }
}
export function withExecFollowupSource<T>(
  queued: FollowupRun,
  defaults: FollowupRunnerParams,
  captureNative: ExecFollowupSourceContext["captureNative"],
  run: () => T,
): T {
  // Retain only the real source routing, grants and native delivery callbacks.
  // The original user-turn recorder, prompt body and transcript are not custody.
  const snapshot: SourceOrigin = withExecRequestOwners(
    {
      run: queued.run,
      operatorAuthority: queued.operatorAuthority,
      toolsAllow: queued.toolsAllow?.slice(),
      disableTools: queued.disableTools,
      originatingChannel: queued.originatingChannel,
      originatingTo: queued.originatingTo,
      originatingChatId: queued.originatingChatId,
      originatingAccountId: queued.originatingAccountId,
      originatingThreadId: queued.originatingThreadId,
      originatingReplyToId: queued.originatingReplyToId,
      originatingReplyToMode: queued.originatingReplyToMode,
      originatingChatType: queued.originatingChatType,
      queuedFollowupReplyDisposition: queued.queuedFollowupReplyDisposition,
    },
    readExecRequestOwners(queued),
  );
  const deliveryDefaults: FollowupRunnerParams = {
    ...defaults,
    sessionStore: defaults.storePath ? undefined : defaults.sessionStore,
  };
  return source.run(
    {
      queued: snapshot,
      defaults: deliveryDefaults,
      sessionId: queued.run.sessionId,
      captureNative,
    },
    () => withInheritedExecRequestOwners(queued, run),
  );
}

/** Capture before launch. The process never borrows a later caller or newer session. */
/** Bound at native tool construction; Code Mode may invoke the tool later. */
export function bindExecFollowupSource() {
  const origin = source.getStore();
  return origin
    ? (
        sessionKey: string | undefined,
        ceiling?: readonly string[],
        owners?: readonly ExecRequestOwner[],
      ) => source.run(origin, () => captureExecFollowupSource(sessionKey, ceiling, owners))
    : undefined;
}

export async function captureExecFollowupSource(
  sessionKey: string | undefined,
  ceiling?: readonly string[],
  requestOwners?: readonly ExecRequestOwner[],
) {
  const origin = source.getStore();
  if (!origin || !sessionKey || origin.queued.run.sessionKey !== sessionKey) {
    return undefined;
  }
  return origin.captureNative(origin, sessionKey, ceiling, requestOwners);
}
