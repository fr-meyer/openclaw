import { getGatewayToolCallerIdentity } from "../../agents/tools/gateway-caller-context.js";
import { loadSessionEntry } from "../../config/sessions/session-accessor.js";
import { captureOperatorToolGatewayContinuationContext } from "../../gateway/operator-tool-gateway-context.js";
import {
  retainExecRequestSource,
  type ExecRequestOwner,
  execRequestAbortSignal,
  readExecSourceToolCeiling,
  readExecRequestOwners,
  withExecRequestOwners,
} from "../../infra/exec-request-context.js";
import { scheduleFollowupDrainAfterReplyOperationClear } from "./agent-runner-core.js";
import { installExecFollowupSourceGuard } from "./exec-followup-metadata.js";
import type { ExecFollowupSourceContext } from "./exec-followup-source.js";
import { createFollowupRunner } from "./followup-runner.js";
import {
  completeFollowupRunLifecycle,
  enqueueFollowupRun,
  scheduleFollowupDrain,
  resolveQueueSettings,
} from "./queue.js";
import type { FollowupRun } from "./queue/types.js";
import { replyRunRegistry } from "./reply-run-registry.js";
type Outcome = "settled" | "refused" | "cancelled" | "coalesced";
type Receipt = { cancel: () => boolean; settled: Promise<Outcome> };
export async function captureNativeExecFollowupSource(
  origin: ExecFollowupSourceContext,
  sessionKey: string | undefined,
  ceiling?: readonly string[],
  requestOwners?: readonly ExecRequestOwner[],
) {
  if (!origin || !sessionKey || origin.queued.run.sessionKey !== sessionKey) {
    return undefined;
  }
  const { queued: original, defaults } = origin;
  const entry = defaults.storePath
    ? loadSessionEntry({ storePath: defaults.storePath, sessionKey })
    : (defaults.sessionStore?.[sessionKey] ?? defaults.sessionEntry);
  const sessionId = origin.sessionId;
  const revision = entry?.lifecycleRevision;
  if (entry && entry.sessionId !== sessionId) {
    throw new Error("Exec origin session changed before capture");
  }
  const callerToolCheck = getGatewayToolCallerIdentity()?.assertToolAllowed;
  const actualToolCeiling = (ceiling ?? readExecSourceToolCeiling())?.filter((name) => {
    try {
      callerToolCheck?.(name);
      return true;
    } catch {
      return false;
    }
  });
  if (!actualToolCeiling) {
    throw new Error("Exec completion requires the real admitted provider tool ceiling");
  }
  const captured = await captureOperatorToolGatewayContinuationContext();
  const authority = captured?.operatorAuthority ?? original.operatorAuthority;
  let releaseAuthority: (() => void) | undefined;
  let active = true;
  let transferred = false;
  try {
    authority?.assertCurrent();
    releaseAuthority = authority?.retain?.();
  } catch (error) {
    captured?.release();
    throw error;
  }
  const check = () => {
    if (!active) {
      throw new Error("Exec completion source is disposed");
    }
    for (const owner of requestOwners ?? []) {
      owner.signal.throwIfAborted();
    }
    captured?.assertCurrent();
    authority?.assertCurrent();
    const current = defaults.storePath
      ? loadSessionEntry({ storePath: defaults.storePath, sessionKey })
      : (defaults.sessionStore?.[sessionKey] ?? defaults.sessionEntry);
    if (
      (entry &&
        (!current || current.sessionId !== sessionId || current.lifecycleRevision !== revision)) ||
      (!entry && current && current.sessionId !== sessionId)
    ) {
      throw new Error("Exec completion target generation changed");
    }
  };
  const release = () => {
    if (!active) {
      return;
    }
    active = false;
    try {
      releaseAuthority?.();
    } finally {
      try {
        captured?.release();
      } finally {
        settleSource();
      }
    }
  };
  // Explicit detached services pass no request owners; their lifetime remains supervisor-owned.
  const owners = requestOwners;
  let settleSource!: () => void;
  const sourceSettled = new Promise<void>((resolve) => {
    settleSource = resolve;
  });
  retainExecRequestSource(owners, sourceSettled);
  let runner: ReturnType<typeof createFollowupRunner>;
  try {
    runner = createFollowupRunner(defaults, captureNativeExecFollowupSource);
  } catch (error) {
    release();
    throw error;
  }
  return {
    release,
    run<T>(run: () => T): T {
      check();
      return captured ? captured.run(run) : run();
    },
    enqueue(text: string, ownerMetadata: object): Receipt {
      check();
      if (transferred) {
        throw new Error("Exec completion source already transferred");
      }
      transferred = true;
      const eventOwners = readExecRequestOwners(ownerMetadata) ?? owners;
      execRequestAbortSignal(eventOwners)?.throwIfAborted();
      let resolve!: (outcome: Outcome) => void;
      const settled = new Promise<Outcome>((done) => {
        resolve = done;
      });
      const cancelController = new AbortController();
      let outcome: Outcome = "refused";
      let completed = false;
      const finish = () => {
        if (completed) {
          return;
        }
        completed = true;
        resolve(
          signals.some((signal) => signal.aborted) || item.queueAbortSignal?.aborted
            ? "cancelled"
            : outcome,
        );
        release();
      };
      const signals = [
        cancelController.signal,
        captured?.signal,
        authority?.signal,
        execRequestAbortSignal(eventOwners),
      ].filter((s): s is AbortSignal => Boolean(s));
      // Do not copy original turn lifecycle/transcript ownership or reuse its message id.
      const item: FollowupRun = withExecRequestOwners(
        {
          prompt: text,
          transcriptPrompt: text,
          run: {
            ...original.run,
            sessionId,
            inputProvenance: { kind: "internal_system", sourceTool: "exec" },
          },
          operatorAuthority: authority,
          admissionSessionId: sessionId,
          toolsAllow: actualToolCeiling?.slice() ?? original.toolsAllow?.slice(),
          disableTools: original.disableTools || actualToolCeiling.length === 0,
          enqueuedAt: Date.now(),
          disableCollectBatching: true,
          originatingChannel: original.originatingChannel,
          originatingTo: original.originatingTo,
          originatingChatId: original.originatingChatId,
          originatingAccountId: original.originatingAccountId,
          originatingThreadId: original.originatingThreadId,
          originatingReplyToId: original.originatingReplyToId,
          originatingReplyToMode: original.originatingReplyToMode,
          originatingChatType: original.originatingChatType,
          queuedFollowupReplyDisposition: original.queuedFollowupReplyDisposition,
          abortSignal: AbortSignal.any(signals),
          turnAdoptionLifecycle: {
            admission: "cancel-only",
            onAdopted: () => {
              check();
              outcome = "settled";
            },
            onAbandoned: () => {
              if (outcome !== "coalesced") {
                outcome = cancelController.signal.aborted ? "cancelled" : "refused";
              }
            },
            onSettled: finish,
          },
          onQueueDisposition: () => {
            outcome = "coalesced";
          },
        },
        eventOwners,
      );
      installExecFollowupSourceGuard(item, () => {
        try {
          check();
        } catch (error) {
          outcome = "refused";
          throw error;
        }
      });
      try {
        const enqueue = () =>
          enqueueFollowupRun(
            sessionKey,
            item,
            {
              ...resolveQueueSettings({
                cfg: original.run.config,
                channel: original.originatingChannel,
                sessionEntry: entry,
              }),
              mode: "followup",
            },
            "none",
            runner,
            false,
          );
        const accepted = captured ? captured.run(enqueue) : enqueue();
        if (!accepted) {
          completeFollowupRunLifecycle(item);
        } else {
          const activeOwner = replyRunRegistry.get(sessionKey);
          if (activeOwner) {
            scheduleFollowupDrainAfterReplyOperationClear({
              operation: activeOwner,
              queueKey: sessionKey,
              runFollowup: runner,
            });
          } else {
            scheduleFollowupDrain(sessionKey, runner);
          }
        }
      } catch (error) {
        completeFollowupRunLifecycle(item);
        throw error;
      }
      return {
        settled,
        cancel: () => {
          if (completed || cancelController.signal.aborted) {
            return false;
          }
          cancelController.abort();
          return true;
        },
      };
    },
  };
}
