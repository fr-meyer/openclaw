/** Owns captured destinations and cancellation for background exec completion notifications. */
import {
  captureSessionEventTargetForHost as captureSessionEventTarget,
  enqueueSessionEventForHost as enqueueSessionEvent,
} from "../auto-reply/reply/session-event-handoff.js";
import { readOperatorToolGatewayAuthority } from "../gateway/operator-tool-gateway-authority.js";
import type { captureOperatorToolGatewayContinuationContext } from "../gateway/server-plugin-in-process-dispatch.js";
import { formatErrorMessage } from "../infra/errors.js";
import { resolveEventSessionKeyForPolicy } from "../infra/event-session-routing.js";
import { readExecRequestOwners, withExecRequestOwners } from "../infra/exec-request-context.js";
import { withSystemEventOwner } from "../infra/system-event-ownership.js";
import { enqueueSystemEventWithReceipt } from "../infra/system-events.js";
import { logWarn } from "../logger.js";
import { getPluginRuntimeGatewayRequestScope } from "../plugins/runtime/gateway-request-scope.js";
import { parseAgentSessionKey } from "../routing/session-key.js";
import { isSubagentSessionKey } from "../sessions/session-key-utils.js";
import { recordNotifyOnExitRemoval, tail, type ProcessSession } from "./bash-process-registry.js";
import {
  appendExecTimeoutRetryGuidance,
  compactNotifyOutput,
  renderExecExitLabel,
} from "./bash-tools.exec-output.js";
import { getGatewayToolCallerIdentity } from "./tools/gateway-caller-context.js";

const DEFAULT_NOTIFY_TAIL_CHARS = 400;

type ExecExitContinuation = NonNullable<
  Awaited<ReturnType<typeof captureOperatorToolGatewayContinuationContext>>
>;
// Process output retention must neither own nor retire a completion's source.
const exitContinuations = new WeakMap<ProcessSession, ExecExitContinuation>();

/** Release only untransferred notification custody, independently of process cleanup. */
export function releaseExecExitNotification(session: ProcessSession): void {
  const continuation = exitContinuations.get(session);
  exitContinuations.delete(session);
  continuation?.release();
}

/** Capture the original session before spawning work that may outlive its turn. */
export function prepareExecExitNotification(
  session: ProcessSession,
  subagentSession: boolean,
): Promise<void> | undefined {
  if (
    !session.notifyOnExit ||
    !session.sessionKey ||
    subagentSession ||
    isSubagentSessionKey(session.sessionKey)
  ) {
    return undefined;
  }
  const targetKey = resolveEventSessionKeyForPolicy(session.sessionKey, session.eventRouting ?? {});
  const owner = session.agentId ?? parseAgentSessionKey(targetKey)?.agentId;
  if (!owner) {
    return undefined;
  }
  const originalOperatorAuthority =
    getGatewayToolCallerIdentity()?.operatorAuthority ??
    readOperatorToolGatewayAuthority()?.operatorRunAuthority ??
    getPluginRuntimeGatewayRequestScope()?.client?.internal?.operatorRunAuthority;
  return (async () => {
    let continuation: ExecExitContinuation | undefined;
    try {
      // Capture under the live launch caller, never under a later completion caller.
      const { captureOperatorToolGatewayContinuationContext: captureContinuation } =
        await import("../gateway/server-plugin-in-process-dispatch.js");
      continuation = await captureContinuation({ agentId: owner, sessionKey: targetKey });
      if (originalOperatorAuthority && !continuation?.operatorAuthority) {
        throw new Error("Exec completion lost its original operator source");
      }
      const target = await captureSessionEventTarget(owner, targetKey);
      continuation?.assertCurrent();
      session.notifySessionTarget = target;
      if (continuation) {
        exitContinuations.set(session, continuation);
        continuation = undefined;
      }
    } catch (error) {
      // Failure closes only automatic notification, not process execution or inspection.
      logWarn(
        `exec: automatic completion has no admitted source or destination (${formatErrorMessage(error)}); use process poll.`,
      );
    } finally {
      continuation?.release();
    }
  })();
}

export function maybeNotifyOnExit(
  session: ProcessSession,
  status: "completed" | "failed",
  subagentSession: boolean,
) {
  if (
    !session.backgrounded ||
    !session.notifyOnExit ||
    session.requestCancelled ||
    readExecRequestOwners(session)?.some((owner) => owner.signal.aborted) ||
    session.exitNotified ||
    session.terminalPollObserved
  ) {
    return;
  }
  const sessionKey = session.sessionKey?.trim();
  if (!sessionKey) {
    return;
  }
  session.exitNotified = true;
  // Requested stops must not wake another turn to relay leftover output.
  if (session.exitReason === "manual-cancel" && session.finalizationFailed !== true) {
    return;
  }
  const exitLabel = renderExecExitLabel(session);
  const output = compactNotifyOutput(
    tail(session.tail || session.aggregated || "", DEFAULT_NOTIFY_TAIL_CHARS),
  );
  if (
    status === "completed" &&
    session.exitCode === 0 &&
    !output &&
    session.notifyOnExitEmptySuccess !== true
  ) {
    return;
  }
  const summary = output
    ? `Exec ${status} (${session.id.slice(0, 8)}, ${exitLabel}) :: ${output}`
    : `Exec ${status} (${session.id.slice(0, 8)}, ${exitLabel})`;
  const eventText = appendExecTimeoutRetryGuidance(summary, session.exitReason);
  const eventRouting = session.eventRouting ?? {};
  const eventSessionKey = resolveEventSessionKeyForPolicy(sessionKey, eventRouting);
  const eventOptions = withExecRequestOwners(
    {
      sessionKey: eventSessionKey,
      contextKey: `exec:${session.id}`,
      deliveryContext: session.notifyDeliveryContext,
      fromConversationTurn: session.notifyFromConversationTurn,
    },
    readExecRequestOwners(session),
  );
  if (!subagentSession && !isSubagentSessionKey(sessionKey)) {
    const agentId = session.agentId ?? parseAgentSessionKey(eventSessionKey)?.agentId;
    if (!agentId || !session.notifySessionTarget) {
      logWarn(
        `exec: completion ${session.id} has no admitted session destination; inspect its process result.`,
      );
      return;
    }
    const continuation = exitContinuations.get(session);
    try {
      const enqueue = () =>
        enqueueSessionEvent(eventText, {
          ...eventOptions,
          agentId,
          source: "exec",
          expectedTarget: session.notifySessionTarget,
          ...(continuation
            ? {
                operatorAuthority: continuation.operatorAuthority,
                assertCurrent: continuation.assertCurrent,
                abortSignal: continuation.signal,
              }
            : {}),
        });
      // The explicit admission source and ambient bootstrap context are the same capture.
      const receipt = continuation ? continuation.run(enqueue) : enqueue();
      exitContinuations.delete(session);
      // Receipt settlement, not process exit or acceptance, now owns release.
      void receipt.settled.then(
        (outcome) => {
          try {
            if (outcome.status === "failed") {
              logWarn(
                `exec: completion delivery failed (${outcome.error}); inspect the process result.`,
              );
            }
          } finally {
            continuation?.release();
          }
        },
        (error: unknown) => {
          try {
            logWarn(
              `exec: completion settlement failed (${formatErrorMessage(error)}); inspect the process result.`,
            );
          } finally {
            continuation?.release();
          }
        },
      );
      recordNotifyOnExitRemoval(session, receipt.cancel);
    } catch (error) {
      logWarn(
        `exec: completion was not admitted (${formatErrorMessage(error)}); inspect the process result.`,
      );
    }
    return;
  }
  // Subagent results remain available to process poll and the announce owner.
  const remove = enqueueSystemEventWithReceipt(
    eventText,
    session.agentId ? withSystemEventOwner(eventOptions, session.agentId) : eventOptions,
    { allowDuplicate: true },
  );
  if (remove) {
    recordNotifyOnExitRemoval(session, remove);
  }
}
