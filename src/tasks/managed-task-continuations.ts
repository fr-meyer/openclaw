import { createHash } from "node:crypto";
import type {
  PluginSessionSchedulerJobHandle,
  PluginSessionTurnScheduleParams,
  PluginSessionTurnUnscheduleByTagParams,
  PluginSessionTurnUnscheduleByTagResult,
} from "../plugins/host-hooks.js";
import type { PluginRecord } from "../plugins/registry-types.js";
import type { ManagedTaskService } from "./managed-task-flow-service.js";

/** A separate, host-owned capability. It never supplies the generic cron API. */
export type ManagedContinuationService = {
  bind(
    record: PluginRecord,
    tasks: ManagedTaskService,
    assertCurrent: () => void,
  ):
    | {
        schedule(
          input: PluginSessionTurnScheduleParams,
        ): Promise<PluginSessionSchedulerJobHandle | undefined>;
        clear(
          input: PluginSessionTurnUnscheduleByTagParams,
        ): Promise<PluginSessionTurnUnscheduleByTagResult | undefined>;
      }
    | undefined;
};

export const continuationPluginId = "mergeguez-pr-lifecycle";
export const continuationRuntimeDigest =
  "31377ee1c1873d1496e75973e25fc3b0f85c1ff4a83943da23955fada02ecaf9";
export const continuationController = continuationPluginId + "/v1";
export const receiptDigest = (facts: unknown[]) =>
  createHash("sha256").update(JSON.stringify(facts)).digest("hex");

export type ManagedContinuation = {
  flowId: string;
  expectedRevision: number;
  action: "continue" | "recover";
};
const prefix = "Native PR lifecycle wake. Call mergeguez_pr_lifecycle exactly once with ";
const suffix =
  ". Do not perform repository work. Do not call message, sessions_send, cron, or any status " +
  "or polling tool. Do not wait for a worker. After the single controller call returns, stop.";

export function continuationMessage({
  action,
  flowId,
  expectedRevision,
}: ManagedContinuation): string {
  return prefix + JSON.stringify({ action, flowId, expectedRevision }) + suffix;
}

export function continuationTag(flowId: string) {
  return "mprl-" + flowId.replace(/[^a-zA-Z0-9-]/gu, "").slice(0, 24);
}

export function isContinuation(value: unknown): value is ManagedContinuation {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    "flowId" in value &&
    typeof value.flowId === "string" &&
    /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/u.test(value.flowId) &&
    "expectedRevision" in value &&
    typeof value.expectedRevision === "number" &&
    Number.isSafeInteger(value.expectedRevision) &&
    value.expectedRevision >= 0 &&
    "action" in value &&
    (value.action === "continue" || value.action === "recover")
  );
}

export function decodeContinuation(input: PluginSessionTurnScheduleParams) {
  if (!input.tag?.startsWith("mprl-")) {
    return undefined;
  }
  const { sessionKey, agentId, tag, message } = input;
  if (
    !("delayMs" in input) ||
    !Number.isSafeInteger(input.delayMs) ||
    !agentId ||
    sessionKey.split(":")[1] !== agentId ||
    input.deleteAfterRun !== true ||
    input.deliveryMode !== "none" ||
    Object.keys(input).length !== 8 ||
    message.length > 1024 ||
    !message.startsWith(prefix) ||
    !message.endsWith(suffix)
  ) {
    throw new Error("Unsupported managed continuation");
  }
  const wake: unknown = JSON.parse(message.slice(prefix.length, -suffix.length));
  if (
    !isContinuation(wake) ||
    message !== continuationMessage(wake) ||
    tag !== continuationTag(wake.flowId) ||
    input.name !== "Mergeguez PR lifecycle " + wake.action + " " + wake.flowId ||
    (wake.action === "continue"
      ? input.delayMs !== 1000
      : input.delayMs < 300_000 || input.delayMs > 604_800_000)
  ) {
    throw new Error("Managed continuation envelope does not match the controller");
  }
  return { sessionKey, agentId, tag, wake, delayMs: input.delayMs };
}
