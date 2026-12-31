import {
  readAdmittedRunOperatorAuthority,
  type AdmittedRunContext,
} from "../agents/admitted-run-context.js";
import type { StartAgentRunExecutionParams } from "./agent-turn/agent-run-execution-types.js";
import type { AgentTurnPrincipal } from "./agent-turn/types.js";
import {
  readGatewayDeviceSourceAuthority,
  readGatewayDeviceSourceIdentity,
} from "./device-revocation.js";
import type { GatewayOperatorRunAdmissionInput } from "./operator-run-authority.js";
import type { AgentRunRequest } from "./server-methods/agent-request-types.js";
import type { GatewayClient, GatewayRequestContext } from "./server-methods/shared-types.js";

export type PromptPublisherIntent = Readonly<{
  idempotencyKey: string;
  profileId: string;
  agentId: string;
  sessionKey: string;
}>;

export type PromptPublisherCoordinator = Readonly<{
  status: string;
  enroll(input: {
    client: GatewayClient;
    principal: AgentTurnPrincipal;
    active: AdmittedRunContext;
    sourceAuthority: GatewayOperatorRunAdmissionInput["sourceAuthority"];
    hasCurrentClientAuthority: () => boolean;
  }): Promise<void>;
  withdraw(): Promise<void>;
}>;

type Turn = {
  context: GatewayRequestContext;
  principal: AgentTurnPrincipal | null;
  client: GatewayClient | null;
  request: AgentRunRequest;
  hasCurrentClientAuthority?: () => boolean;
};
type PostAdmission = (active: AdmittedRunContext) => Promise<void>;
type Execution = Pick<
  StartAgentRunExecutionParams,
  "context" | "client" | "request" | "resolvedSessionKey" | "activeSessionAgentId" | "prepared"
>;

const used = new WeakSet<GatewayRequestContext>();
const bindings = new WeakMap<GatewayRequestContext, (turn: Turn) => void>();
const recorded = new WeakMap<
  AgentTurnPrincipal,
  (params: Execution) => PostAdmission | undefined
>();
// Only an in-flight authenticated admission can be rechecked by native consent.
const asking = new WeakMap<AgentTurnPrincipal, (client: GatewayClient) => boolean>();
export function isPromptPublisherOperator(
  client: GatewayClient,
  principal: AgentTurnPrincipal,
): boolean {
  return asking.get(principal)?.(client) === true;
}

const directFields = new Set(["message", "agentId", "sessionKey", "idempotencyKey"]);

// Called only by the checked deployment owner after normal Gateway readiness.
// Selecting one future RPC permits asking a question. It authorizes no action.
export function bindPromptPublisherInvocation({
  context,
  coordinator,
  intent,
}: {
  context: GatewayRequestContext;
  coordinator: PromptPublisherCoordinator;
  intent: PromptPublisherIntent;
}): Readonly<{ withdraw(): Promise<void> }> {
  const { idempotencyKey, profileId, agentId, sessionKey } = intent;
  if (
    used.has(context) ||
    context.resolveGatewayContext?.() !== context ||
    !Object.isFrozen(coordinator) ||
    coordinator.status !== "ready" ||
    typeof coordinator.enroll !== "function" ||
    typeof coordinator.withdraw !== "function" ||
    !Object.isFrozen(intent) ||
    [idempotencyKey, profileId, agentId, sessionKey].some(
      (value) =>
        typeof value !== "string" || !value.trim() || value.trim() !== value || value.length > 256,
    ) ||
    !sessionKey.startsWith("agent:" + agentId + ":")
  ) {
    throw new Error("Publisher invocation unavailable");
  }

  let running: Promise<void> | undefined;
  let closing: Promise<void> | undefined;
  const current = () =>
    !closing &&
    !running &&
    coordinator.status === "ready" &&
    context.resolveGatewayContext?.() === context;
  function capture({ principal, client, request, hasCurrentClientAuthority }: Turn) {
    if (
      !client ||
      !principal ||
      !hasCurrentClientAuthority ||
      request.idempotencyKey !== idempotencyKey ||
      client.authenticatedUserProfile?.profileId !== profileId ||
      !readGatewayDeviceSourceIdentity(hasCurrentClientAuthority)
    ) {
      return;
    }
    const {
      connId: connection,
      internal: original,
      authenticatedUserProfile: profile,
      connect,
    } = client;
    const operator = (candidate: GatewayClient) => {
      const { internal } = client;
      const { internal: retained } = principal;
      return (
        candidate === client &&
        context.resolveGatewayContext?.() === context &&
        connection !== undefined &&
        connection.length > 0 &&
        !client.invalidated &&
        !client.connectionSignal?.aborted &&
        client.connId === connection &&
        principal.connId === connection &&
        client.connect === connect &&
        principal.connect === connect &&
        internal === original &&
        retained === original &&
        internal?.authenticatedOperator === true &&
        !internal.syntheticClient &&
        !internal.operatorRunAuthority &&
        !internal.agentRuntimeIdentity &&
        !internal.agentToolCaller &&
        !internal.approvalRuntime &&
        client.authenticatedUserProfile === profile &&
        principal.authenticatedUserProfile === profile &&
        profile?.profileId === profileId &&
        context.getClientConnIds?.((other) => other === client).has(connection) === true &&
        readGatewayDeviceSourceAuthority(hasCurrentClientAuthority)?.() === true
      );
    };
    const direct = () =>
      current() &&
      request.idempotencyKey === idempotencyKey &&
      request.agentId === agentId &&
      request.sessionKey === sessionKey &&
      Object.keys(request).every((key) => directFields.has(key)) &&
      operator(client);
    if (!direct()) {
      return;
    }
    recorded.set(principal, (params) => {
      if (
        params.context !== context ||
        params.request !== request ||
        params.resolvedSessionKey !== sessionKey ||
        params.activeSessionAgentId !== agentId ||
        !direct()
      ) {
        return undefined;
      }
      const { operatorAuthority, operationalRunInstance } = params.prepared;
      if (
        !operatorAuthority ||
        operatorAuthority.profileId !== profileId ||
        !operationalRunInstance
      ) {
        return undefined;
      }
      // The RPC key selects a question. Admission owns the live run instance,
      // including its lifetime and the authenticated operator's authority.
      return async (active) => {
        if (
          !direct() ||
          active.operationalRunInstance !== operationalRunInstance ||
          readAdmittedRunOperatorAuthority(active) !== operatorAuthority
        ) {
          return;
        }
        // Reserve before the first asynchronous call. Do not transfer ownership
        // of the request's live access grant to the temporary comparison probe.
        bindings.delete(context);
        running = Promise.resolve().then(async () => {
          if (closing) {
            return;
          }
          asking.set(principal, operator);
          try {
            await coordinator.enroll({
              client,
              principal,
              active,
              sourceAuthority: undefined,
              hasCurrentClientAuthority,
            });
          } catch {
            // Consent refusal closes the publisher, not the user's ordinary turn.
            // The owner still observes cleanup failures via its shutdown join.
            await coordinator.withdraw().catch(() => undefined);
          } finally {
            asking.delete(principal);
          }
        });
        await running;
      };
    });
  }
  used.add(context);
  bindings.set(context, capture);
  return Object.freeze({
    withdraw() {
      if (!closing) {
        const completion = Promise.withResolvers<void>();
        closing = completion.promise;
        bindings.delete(context);
        // Abort the native question before joining its pending admission.
        const stop = async () => coordinator.withdraw();
        void Promise.allSettled([stop(), running]).then((results) => {
          if (results.some((result) => result.status === "rejected")) {
            completion.reject(new Error("Publisher invocation withdrawal failed"));
          } else {
            completion.resolve();
          }
        });
      }
      return closing;
    },
  });
}

// The authenticated agent RPC is the only producer. No message text, command,
// config field, or request object can install a binding.
export function capturePromptPublisherTurn(turn: Turn): void {
  bindings.get(turn.context)?.(turn);
}

export function promptPublisherPostAdmission(params: Execution): PostAdmission | undefined {
  if (!params.client) {
    return undefined;
  }
  const consume = recorded.get(params.client);
  recorded.delete(params.client);
  return consume?.(params);
}
