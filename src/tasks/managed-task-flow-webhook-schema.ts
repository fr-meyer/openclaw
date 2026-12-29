// The historical TaskFlow envelope had exactly thirteen actions. Controller,
// sender and delivery authority are established separately by the host.
import { z } from "zod";

const text = z.string().trim().min(1);
const optional = text.nullable().optional();
const time = z.number().int().nonnegative();
const policy = z.enum(["done_only", "state_changes", "silent"]).optional();
const byId = { flowId: text };
const revision = { ...byId, expectedRevision: time };
const state = { ...revision, stateJson: z.json().optional() };
const blocked = { blockedTaskId: optional, blockedSummary: optional };
export const webhookActionSchema = z.discriminatedUnion("action", [
  z.strictObject({
    action: z.literal("create_flow"),
    controllerId: text.optional(),
    goal: text,
    status: z.enum(["queued", "running", "waiting", "blocked"]).optional(),
    notifyPolicy: policy,
    currentStep: optional,
    stateJson: z.json().optional(),
    waitJson: z.json().optional(),
  }),
  z.strictObject({ action: z.literal("get_flow"), ...byId }),
  z.strictObject({ action: z.literal("list_flows") }),
  z.strictObject({ action: z.literal("find_latest_flow") }),
  z.strictObject({ action: z.literal("resolve_flow"), token: text }),
  z.strictObject({ action: z.literal("get_task_summary"), ...byId }),
  z.strictObject({
    action: z.literal("set_waiting"),
    ...state,
    ...blocked,
    currentStep: optional,
    waitJson: z.json().optional(),
  }),
  z.strictObject({
    action: z.literal("resume_flow"),
    ...state,
    currentStep: optional,
    status: z.enum(["queued", "running"]).optional(),
  }),
  z.strictObject({ action: z.literal("finish_flow"), ...state }),
  z.strictObject({ action: z.literal("fail_flow"), ...state, ...blocked }),
  z.strictObject({ action: z.literal("request_cancel"), ...revision }),
  z.strictObject({ action: z.literal("cancel_flow"), ...byId }),
  z
    .strictObject({
      action: z.literal("run_task"),
      ...byId,
      runtime: z.enum(["subagent", "acp"]),
      task: text,
      sourceId: text.optional(),
      childSessionKey: text.optional(),
      parentTaskId: text.optional(),
      agentId: text.optional(),
      runId: text,
      label: text.optional(),
      preferMetadata: z.boolean().optional(),
      notifyPolicy: policy,
      status: z.enum(["queued", "running"]).optional(),
      startedAt: time.optional(),
      lastEventAt: time.optional(),
      progressSummary: optional,
    })
    .refine(
      (row) =>
        row.status === "running" ||
        (row.startedAt === undefined &&
          row.lastEventAt === undefined &&
          row.progressSummary === undefined),
    ),
]);
export type WebhookAction = z.infer<typeof webhookActionSchema>;
