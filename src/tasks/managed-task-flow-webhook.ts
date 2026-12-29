import { createHash } from "node:crypto";
import type {
  BoundManagedTaskFlows,
  BoundManagedTaskRuns,
  ManagedTaskFlowCreate,
  ManagedTaskFlowMutation,
  ManagedTaskFlowRecord,
  ManagedTaskFlowResume,
  ManagedTaskRunRecord,
} from "./managed-task-flow-contract.js";

type Create = Pick<
  ManagedTaskFlowCreate,
  "controllerId" | "goal" | "status" | "notifyPolicy" | "currentStep" | "stateJson" | "waitJson"
>;
type Mutation = Awaited<ReturnType<BoundManagedTaskFlows["finish"]>>;
type CancelRequest = Pick<ManagedTaskFlowMutation, "flowId" | "expectedRevision">;
type Cancel = {
  found: boolean;
  cancelled: boolean;
  reason?: string;
  flow?: ManagedTaskFlowRecord;
  tasks?: ManagedTaskRunRecord[];
};
type Run = {
  flowId: string;
  runtime: "subagent" | "acp";
  task: string;
  runId?: string;
  childSessionKey?: string;
  sourceId?: string;
  parentTaskId?: string;
  agentId?: string;
  label?: string;
  preferMetadata?: boolean;
  notifyPolicy?: ManagedTaskFlowRecord["notifyPolicy"];
  status?: "queued" | "running";
  startedAt?: number;
  lastEventAt?: number;
  progressSummary?: string | null;
};
type Recorded =
  | { created: true; flow: ManagedTaskFlowRecord; task: ManagedTaskRunRecord }
  | { created: false; found: boolean; reason?: string; flow?: ManagedTaskFlowRecord };

type WebhookOwner = {
  ownerKey: string;
  controllerId: string;
  assertCurrent(): void;
  requestCancel(input: CancelRequest): Promise<Mutation>;
  cancel(input: { flowId: string }): Promise<Cancel>;
  recordRun(input: Run & { runId: string }): Promise<Recorded>;
};
type Delivery = { routeId: string; sender: string; deliveryId: string };

function deliveryKey({ routeId, sender, deliveryId }: Delivery) {
  for (const value of [routeId, sender, deliveryId]) {
    if (typeof value !== "string" || !value || value.trim() !== value) {
      throw new Error("Incomplete webhook delivery identity");
    }
  }
  return JSON.stringify(["webhook/v1", routeId, sender, deliveryId]);
}

function payloadSha256(fields: Create) {
  return createHash("sha256")
    .update(
      JSON.stringify(fields, (_key, value: unknown) =>
        value && typeof value === "object" && !Array.isArray(value)
          ? Object.fromEntries(
              Object.entries(value).toSorted(([a], [b]) => (a === b ? 0 : a < b ? -1 : 1)),
            )
          : value,
      ),
    )
    .digest("hex");
}

export function bindWebhookOperations<Summary>({
  ownerKey,
  controllerId,
  flows,
  runs,
  extension,
  summarize,
  delivery,
}: {
  ownerKey: string;
  controllerId: string;
  flows: BoundManagedTaskFlows;
  runs: BoundManagedTaskRuns;
  extension: WebhookOwner;
  summarize: (tasks: ManagedTaskRunRecord[]) => Summary;
  delivery?: Delivery;
}) {
  if (
    !ownerKey ||
    !controllerId ||
    flows.sessionKey !== ownerKey ||
    runs.sessionKey !== ownerKey ||
    extension?.ownerKey !== ownerKey ||
    extension?.controllerId !== controllerId ||
    typeof extension.requestCancel !== "function" ||
    typeof extension.cancel !== "function" ||
    typeof extension.recordRun !== "function"
  ) {
    throw new Error("Incomplete scoped webhook owner");
  }
  const deliveryId = delivery === undefined ? undefined : deliveryKey(delivery);
  const current = () => {
    flows.assertCurrent();
    extension.assertCurrent();
  };
  const scoped = (value: ManagedTaskFlowRecord | undefined, expectedId?: string) => {
    if (
      value &&
      (!value.flowId ||
        value.ownerKey !== ownerKey ||
        value.controllerId !== controllerId ||
        value.syncMode !== "managed" ||
        (expectedId !== undefined && value.flowId !== expectedId))
    ) {
      throw new Error("Mismatched flow owner or identity");
    }
  };
  const list = async () => {
    current();
    const values = await flows.list();
    current();
    for (const value of values) {
      scoped(value);
    }
    return values.toSorted((a, b) => b.createdAt - a.createdAt);
  };
  const get = async (flowId: string) => {
    current();
    const value = await flows.get(flowId);
    current();
    scoped(value, flowId);
    return value;
  };
  const task = (row: ManagedTaskRunRecord, flowId: string) => {
    if (!row.id || row.ownerKey !== ownerKey || row.parentFlowId !== flowId) {
      throw new Error("Mismatched task owner or parent");
    }
    return { ...row, taskId: row.id };
  };
  const mutate = async <T extends CancelRequest>(
    input: T,
    update: (arg: T) => Promise<Mutation>,
  ) => {
    current();
    const { flowId } = input;
    const result = await update(input);
    if (!result.applied) {
      current();
    }
    scoped(result.applied ? result.flow : result.current, flowId);
    return result;
  };
  current();
  return Object.freeze({
    tryCreateManaged: async (input: Create) => {
      current();
      const {
        controllerId: requested,
        goal,
        status,
        notifyPolicy,
        currentStep,
        stateJson,
        waitJson,
      } = input;
      if (requested !== controllerId) {
        throw new Error("Mismatched controller");
      }
      const fields = { controllerId, goal, status, notifyPolicy, currentStep, stateJson, waitJson };
      const flow = await flows.createManaged(
        deliveryId
          ? { ...fields, delivery: { deliveryId, payloadSha256: payloadSha256(fields) } }
          : fields,
      );
      if (flow.deduplicated) {
        current();
      }
      scoped(flow);
      return flow;
    },
    get,
    list,
    findLatest: async () => (await list())[0],
    resolve: async (token: string) => {
      const direct = await get(token);
      if (direct || token !== ownerKey) {
        return direct;
      }
      const values = await list();
      return (
        values.find(
          ({ status }) => !["succeeded", "failed", "cancelled", "lost"].includes(status),
        ) ?? values[0]
      );
    },
    getTaskSummary: async (flowId: string) => {
      if (!(await get(flowId))) {
        return undefined;
      }
      current();
      const records = await runs.list();
      current();
      return summarize(
        records.filter((row) => row.parentFlowId === flowId).map((row) => task(row, flowId)),
      );
    },
    setWaiting: (input: ManagedTaskFlowMutation) =>
      mutate(input, (fields) => flows.setWaiting(fields)),
    resume: (input: ManagedTaskFlowResume) => mutate(input, (fields) => flows.resume(fields)),
    finish: (input: ManagedTaskFlowMutation) => mutate(input, (fields) => flows.finish(fields)),
    fail: (input: ManagedTaskFlowMutation) => mutate(input, (fields) => flows.fail(fields)),
    requestCancel: (input: CancelRequest) =>
      mutate(input, (fields) => extension.requestCancel(fields)),
    cancel: async ({ flowId }: { flowId: string }) => {
      current();
      const result = await extension.cancel({ flowId });
      if (!result.cancelled) {
        current();
      }
      scoped(result.flow, flowId);
      return { ...result, tasks: result.tasks?.map((row) => task(row, flowId)) };
    },
    runTask: async (input: Run) => {
      current();
      const { flowId, runId, runtime, task: description, childSessionKey } = input;
      if (!runId || runId.trim() !== runId) {
        const flow = await get(flowId);
        return {
          created: false,
          found: flow !== undefined,
          flow,
          reason: "A confirmed run ID is required.",
        };
      }
      const result = await extension.recordRun({ ...input, runId });
      scoped(result.flow, flowId);
      if (!result.created) {
        current();
        return result;
      }
      const row = task(result.task, flowId);
      if (
        row.runId !== runId ||
        row.runtime !== runtime ||
        row.task !== description ||
        (childSessionKey !== undefined && row.childSessionKey !== childSessionKey)
      ) {
        throw new Error("Mismatched task identity");
      }
      return { ...result, task: row };
    },
  });
}
