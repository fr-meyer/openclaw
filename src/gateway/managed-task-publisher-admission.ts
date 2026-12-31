import type { OpenClawConfig } from "../config/types.openclaw.js";
import { captureOpenClawStateWorkerContext } from "../state/openclaw-state-worker-context.js";
import {
  continuationController,
  continuationPluginId,
} from "../tasks/managed-task-continuations.js";
import type { createVerifiedManagedTaskPublisher } from "./managed-task-publisher-selection.js";
import type { OperatorAdmissionContext } from "./operator-admission.js";

type Authorize = Parameters<typeof createVerifiedManagedTaskPublisher>[0]["authorize"];
type Grant = NonNullable<ReturnType<Authorize>>;
type OriginalOwner = ReturnType<Grant["owner"]>;

// The trusted issuer retains the original source, scope and revocation checks.
// Neither the issuer nor a plugin receives a Gateway or state worker context.
type Scope = Omit<Grant, "context" | "owner"> & {
  context?: never;
  owner(sessionKey: string): Omit<OriginalOwner, "context"> & { context?: never };
};

export type PublisherAuthorization =
  | { authorize: Authorize; authorizeScope?: never }
  | { authorize?: never; authorizeScope: (record: Parameters<Authorize>[0]) => Scope | undefined };

function requireScope(value: unknown): asserts value {
  if (!value) {
    throw new Error("Managed publisher scope is unavailable or retired");
  }
}

export function bindPublisherAuthorization(
  owner: PublisherAuthorization,
  config: OpenClawConfig,
  gateway: OperatorAdmissionContext | undefined,
): Authorize {
  if (owner.authorize !== undefined) {
    requireScope(typeof owner.authorize === "function" && owner.authorizeScope === undefined);
    const authorize = owner.authorize;
    return (record) => {
      requireScope(owner.authorize === authorize && owner.authorizeScope === undefined);
      const grant = authorize.call(owner, record);
      return grant?.config === config ? grant : undefined;
    };
  }
  const issue = owner.authorizeScope;
  requireScope(
    typeof issue === "function" && gateway && typeof gateway.getRuntimeConfig === "function",
  );
  const operatorContext = gateway;
  return (record) => {
    requireScope(record.id === continuationPluginId && owner.authorizeScope === issue);
    const scope = issue.call(owner, record);
    if (scope === undefined) {
      return undefined;
    }
    requireScope(
      scope && Object.isFrozen(scope) && !("context" in scope) && scope.config === config,
    );
    const policy = config.plugins?.entries?.[continuationPluginId]?.config;
    const session = policy?.ownerSessionKey;
    requireScope(typeof session === "string" && session.trim() === session && session.length > 0);
    requireScope(
      typeof scope.owner === "function" && typeof scope.bindSessionAuthority === "function",
    );
    requireScope(scope.assertCurrent() === undefined);
    const context = captureOpenClawStateWorkerContext();
    const assertCurrent = () => {
      context.admission.assertCurrent();
      requireScope(
        owner.authorizeScope === issue &&
          owner.authorize === undefined &&
          scope.config === config &&
          config.plugins?.entries?.[continuationPluginId]?.config === policy &&
          policy?.ownerSessionKey === session &&
          scope.assertCurrent() === undefined,
      );
    };
    assertCurrent();
    return {
      context,
      config,
      assertCurrent,
      ...(scope.webhook === undefined ? {} : { webhook: scope.webhook }),
      bindSessionAuthority(input, kind) {
        assertCurrent();
        requireScope(input.sessionKey === session);
        const selected = scope.bindSessionAuthority(input, kind);
        assertCurrent();
        requireScope(
          selected.ownerKey === session &&
            selected.controllerId === continuationController &&
            Object.is(selected.legacyOwnerObservation, false),
        );
        return selected;
      },
      owner(sessionKey) {
        assertCurrent();
        requireScope(sessionKey === session);
        const original = scope.owner(sessionKey);
        requireScope(original && !("context" in original));
        const source = original.source;
        requireScope(
          source &&
            Object.isFrozen(source) &&
            source.kind === undefined &&
            source.sessionKey === session,
        );
        const verify = () => {
          assertCurrent();
          requireScope(original.source === source && original.assertCurrent() === undefined);
        };
        verify();
        return { source, context: operatorContext, assertCurrent: verify };
      },
    };
  };
}
