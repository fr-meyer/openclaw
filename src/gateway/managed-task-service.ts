import { isRecord } from "@openclaw/normalization-core/record-coerce";
import { matchesManagedRunReceipt } from "../config/sessions/managed-task-run-custody.js";
import type { OpenClawConfig } from "../config/types.openclaw.js";
import type { PluginRecord } from "../plugins/registry-types.js";
import { parseAgentSessionKey, isIncognitoSessionKey } from "../routing/session-key.js";
import type { OpenClawStateWorkerContext } from "../state/openclaw-state-worker-context.types.js";
import type { ManagedTaskService } from "../tasks/managed-task-flow-service.js";
import { createManagedTaskFlowExecute } from "../tasks/managed-task-flow-transport.js";

/** The installed controller's owner roster comes from the live, validated Gateway config. */
function configuredManagedFlowOwners(
  config: OpenClawConfig,
  pluginId: string,
  boundSessionKey: string,
): string[] {
  const entry = config.plugins?.entries?.[pluginId]?.config;
  if (!isRecord(entry)) {
    throw new Error("Managed controller has no configured owner roster");
  }
  if (entry.ownerSessionKey != null && typeof entry.ownerSessionKey !== "string") {
    throw new Error("Configured controller owner key is malformed");
  }
  const keys: string[] = [];
  const add = (candidate: unknown) => {
    if (typeof candidate === "string" && candidate && !keys.includes(candidate)) {
      keys.push(candidate);
    }
  };
  add(entry.ownerSessionKey);
  if (
    !Array.isArray(entry.legacyOwnerSessionKeys) &&
    entry.legacyOwnerSessionKeys !== undefined &&
    entry.legacyOwnerSessionKeys !== null
  ) {
    throw new Error("Configured controller owner roster is malformed");
  }
  for (const candidate of Array.isArray(entry.legacyOwnerSessionKeys)
    ? entry.legacyOwnerSessionKeys
    : []) {
    if (typeof candidate !== "string") {
      throw new Error("Configured controller legacy owner key is malformed");
    }
    add(candidate);
  }
  if (entry.repositories != null && !isRecord(entry.repositories)) {
    throw new Error("Configured controller repository owner roster is malformed");
  }
  for (const policy of Object.values(isRecord(entry.repositories) ? entry.repositories : {})) {
    if (
      !isRecord(policy) ||
      (policy.ownerSessionKey != null && typeof policy.ownerSessionKey !== "string")
    ) {
      throw new Error("Configured controller repository owner key is malformed");
    }
    add(policy.ownerSessionKey);
  }
  if (keys.length === 0) {
    throw new Error("Managed controller has no configured owner roster");
  }
  if (
    keys.length > 64 ||
    !keys.includes(boundSessionKey) ||
    keys.some(
      (key) => key !== key.trim() || !parseAgentSessionKey(key) || isIncognitoSessionKey(key),
    )
  ) {
    throw new Error("Configured controller owner roster is not a canonical bound set");
  }
  return keys;
}

type Grant = NonNullable<ReturnType<ManagedTaskService["admit"]>>;

// The deployment owner verifies the installed source and grants the exact
// plugin instance its session scope. There is no plugin ID-only fallback.
export function createGatewayManagedTaskService(
  admit: (record: PluginRecord) =>
    | (Pick<Grant, "bindSessionAuthority" | "assertCurrent"> & {
        context: OpenClawStateWorkerContext;
        config: OpenClawConfig;
      })
    | undefined,
): ManagedTaskService {
  return {
    admit(record) {
      const grant = admit(record);
      if (!grant) {
        return undefined;
      }
      const { context, config } = grant;
      return {
        bindSessionAuthority(input, kind) {
          context.admission.assertCurrent();
          grant.assertCurrent();
          // Intersect the authenticated caller grant with validated deployment
          // policy. A configured session is never enough to issue authority.
          const owners = configuredManagedFlowOwners(config, record.id, input.sessionKey);
          const scope = grant.bindSessionAuthority(input, kind);
          if (!Object.is(scope.legacyOwnerObservation, false)) {
            throw new Error("Managed task access requires a scoped owner");
          }
          return {
            access: scope.access,
            ...(scope.report === undefined ? {} : { report: scope.report }),
            controllerId: scope.controllerId,
            ownerKey: scope.ownerKey,
            legacyOwnerObservation: false,
            assertCurrent: scope.assertCurrent.bind(scope),
            assertOwnerSelection(keys) {
              if (!keys.includes(input.sessionKey) || keys.some((key) => !owners.includes(key))) {
                throw new Error("Managed capacity selection exceeds the configured roster");
              }
              scope.assertOwnerSelection(keys);
            },
          };
        },
        assertCurrent() {
          context.admission.assertCurrent();
          grant.assertCurrent();
        },
        execute: createManagedTaskFlowExecute(context),
        async cancel(claim, assertCurrent) {
          const { killSubagentRunAdmin } =
            await import("../agents/subagents/registry/subagent-control-kill.js");
          assertCurrent();
          const result = await killSubagentRunAdmin(
            {
              cfg: config,
              sessionKey: claim.childSessionKey,
              expectedOwnerKey: claim.ownerKey,
              expectedRunId: claim.runId,
              expectedTaskRunId: claim.taskId,
              expectedGeneration: claim.generation,
            },
            { managedFlowKill: claim, assertCurrent },
          );
          return {
            cancelled:
              result.found &&
              result.killed &&
              !result.error &&
              matchesManagedRunReceipt(
                { runId: claim.runId, sessionKey: claim.childSessionKey },
                result,
              ),
          };
        },
      };
    },
  };
}
