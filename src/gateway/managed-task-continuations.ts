import type { SessionEventTarget } from "../auto-reply/reply/session-event-contract.js";
import type { GatewayScheduler, GatewaySchedulerScope } from "../infra/gateway-scheduler.js";
import { createCorePluginStateKeyedStoreV2 } from "../plugin-state/plugin-state-store.js";
import type { PluginStateKeyedStore } from "../plugin-state/plugin-state-store.types.js";
import { getPluginInstanceSourceDigest } from "../plugins/plugin-instance-scope.js";
import type { PluginRecord } from "../plugins/registry-types.js";
import { runInDetachedAsyncContext } from "../shared/detached-async-context.js";
import {
  continuationController,
  continuationMessage,
  continuationPluginId,
  continuationRuntimeDigest,
  continuationTag,
  decodeContinuation,
  isContinuation,
  receiptDigest,
  type ManagedContinuation,
  type ManagedContinuationService,
} from "../tasks/managed-task-continuations.js";
import type { ManagedTaskService } from "../tasks/managed-task-flow-service.js";
import type { OperatorAdmissionContext } from "./operator-admission.js";
import type { RestartRecoveryOperatorSource } from "./operator-run-recovery-source.codec.js";

type Receipt = {
  wake: ManagedContinuation;
  sessionKey: string;
  agentId: string;
  binding: string;
  at: number;
  id: string;
  status: "pending" | "accepted" | "failed";
  // Older readers must also hold a handoff whose acknowledgement is unknown.
  dispatchPending?: true;
};
type Owner = {
  // The trusted deployment owner holds the original operator source. The receipt
  // contains only its digest. A replacement requester cannot inherit its work.
  source: RestartRecoveryOperatorSource;
  context: OperatorAdmissionContext;
  assertCurrent(): void;
};
type Admission = {
  sourceDigest: string;
  runtimeSha256: string;
  assertCurrent(): void;
  owner(sessionKey: string): Owner;
};
type Options = {
  scheduler: Pick<GatewayScheduler, "scope">;
  env?: NodeJS.ProcessEnv;
  verifyPackage(record: PluginRecord): Admission | undefined;
  reportFailure(error: unknown): void;
};
type Bound = {
  record: PluginRecord;
  tasks: ManagedTaskService;
  assertCurrent(): void;
};
const slot = (session: string, tag: string) => receiptDigest([session, tag]);
const eventId = (binding: string, { flowId, action, expectedRevision }: ManagedContinuation) =>
  "plugin-event:" +
  receiptDigest([continuationPluginId, binding, flowId, action, expectedRevision]);

function checkRow(key: string, row: Receipt) {
  if (
    !row ||
    !isContinuation(row.wake) ||
    typeof row.sessionKey !== "string" ||
    row.agentId !== row.sessionKey.split(":")[1] ||
    !Number.isSafeInteger(row.at) ||
    row.at <= 0 ||
    !["pending", "accepted", "failed"].includes(row.status) ||
    (row.dispatchPending !== undefined &&
      (!Object.is(row.dispatchPending, true) || row.status !== "failed")) ||
    !/^[a-f0-9]{64}$/u.test(row.binding) ||
    row.id !== eventId(row.binding, row.wake) ||
    key !== slot(row.sessionKey, continuationTag(row.wake.flowId))
  ) {
    throw new Error("Invalid durable managed continuation receipt");
  }
}

function destination(target: SessionEventTarget, agentId: string, sessionKey: string) {
  if (
    target.agentId !== agentId ||
    target.sessionKey !== sessionKey ||
    !target.sessionId ||
    !target.storePath
  ) {
    throw new Error("Managed continuation requires an existing exact owner session");
  }
  return receiptDigest([
    agentId,
    sessionKey,
    target.storePath,
    target.sessionId,
    target.lifecycleRevision,
  ]);
}

async function prepareOwner(
  bound: Bound,
  admission: Admission,
  sessionKey: string,
  agentId: string,
  wake: ManagedContinuation,
) {
  bound.assertCurrent();
  const task = bound.tasks.admit(bound.record);
  const authority = task?.bindSessionAuthority({ sessionKey }, "flow");
  const owner = admission.owner(sessionKey);
  const source = owner.source;
  if (
    !task ||
    !authority ||
    authority.access !== "control" ||
    !Object.is(authority.legacyOwnerObservation, false) ||
    authority.ownerKey !== sessionKey ||
    authority.controllerId !== continuationController ||
    source.kind !== undefined ||
    source.agentId !== agentId ||
    source.sessionKey !== sessionKey
  ) {
    throw new Error("Managed continuation requires the admitted control session");
  }
  const assertCurrent = () => {
    bound.assertCurrent();
    admission.assertCurrent();
    task.assertCurrent();
    authority.assertCurrent();
    owner.assertCurrent();
  };
  assertCurrent();
  const currentFlow = async () => {
    const flow = await task.execute(
      {
        type: "tasks.managedFlows.get",
        input: { controllerId: continuationController, ownerKey: sessionKey, flowId: wake.flowId },
      },
      { assertCurrent },
    );
    assertCurrent();
    if (
      !flow ||
      flow.flowId !== wake.flowId ||
      flow.ownerKey !== sessionKey ||
      flow.controllerId !== continuationController ||
      flow.syncMode !== "managed"
    ) {
      throw new Error("Managed continuation flow is unavailable");
    }
    return (
      flow.revision === wake.expectedRevision &&
      flow.cancelRequestedAt == null &&
      ["running", "queued", "waiting"].includes(flow.status)
    );
  };
  if (!(await currentFlow())) {
    return undefined;
  }
  const [{ restoreScheduledAutomationOperator }, { captureSessionEventTargetForHost }] =
    await Promise.all([
      import("./operator-run-recovery.js"),
      import("../auto-reply/reply/session-event-target.js"),
    ]);
  assertCurrent();
  const restored = await restoreScheduledAutomationOperator({
    source: { kind: "gateway", snapshot: source.snapshot },
    agentId,
    context: owner.context,
    requiredStartScope: "operator.write",
    assertCurrent,
  });
  try {
    assertCurrent();
    const target = await captureSessionEventTargetForHost(agentId, sessionKey, {
      assertCurrent,
      operatorAuthority: restored.authority,
      requiredQueuedStartScope: "operator.write",
      producerPolicy: { toolsAllow: ["mergeguez_pr_lifecycle"] },
    });
    assertCurrent();
    const identity = destination(target, agentId, sessionKey);
    const binding = receiptDigest([
      admission.sourceDigest,
      admission.runtimeSha256,
      source,
      identity,
    ]);
    const guard = () => {
      assertCurrent();
      if (destination(target, agentId, sessionKey) !== identity) {
        throw new Error("Managed continuation owner session changed");
      }
    };
    return { target, binding, guard, currentFlow, release: restored.release };
  } catch (error) {
    restored.release();
    throw error;
  }
}

function openQueue(
  options: Options,
  bound: Bound,
  admission: Admission,
  clock: GatewaySchedulerScope,
) {
  const store = (assertCurrent: () => void): PluginStateKeyedStore<Receipt, 2> =>
    createCorePluginStateKeyedStoreV2<Receipt>(
      {
        ownerId: "core:managed-task-continuations",
        namespace: "owner-turns-v1",
        maxEntries: 4096,
        overflowPolicy: "reject-new",
        env: options.env,
      },
      { assertCurrent },
    );
  // Age alone cannot authorize another handoff of the same flow revision.
  // A newer revision replaces the receipt. Clearing an inactive flow removes it.
  const receipts = store(() => bound.assertCurrent());
  const inFlight = new Set<string>();
  async function fire(key: string, id: string) {
    if (inFlight.has(id)) {
      return;
    }
    inFlight.add(id);
    try {
      const observed = await receipts.observe(key);
      const row = observed.value;
      if (!row || row.id !== id || row.status !== "pending") {
        return;
      }
      checkRow(key, row);
      const { sessionKey, agentId, wake } = row;
      const prepared = await prepareOwner(bound, admission, sessionKey, agentId, wake);
      if (!prepared) {
        await receipts.compareAndApply(key, observed.comparison, {
          operation: "delete",
          action: "delete",
        });
        return;
      }
      try {
        if (row.binding !== prepared.binding) {
          throw new Error("Managed continuation source or destination changed");
        }
        const { enqueueSessionEventForHost } =
          await import("../auto-reply/reply/session-event-handoff.js");
        const current = await receipts.observe(key);
        if (current.comparison !== observed.comparison) {
          return;
        }
        const owned = store(prepared.guard);
        const stillNeeded = async (comparison: string) => {
          if (await prepared.currentFlow()) {
            return true;
          }
          // Only a confirmed stale flow can release this exact, unsubmitted wake.
          await owned.compareAndApply(key, comparison, { operation: "delete", action: "delete" });
          return false;
        };
        if (!(await stillNeeded(current.comparison))) {
          return;
        }
        // Claim before enqueue. If we lose the reply, a replacement scheduler
        // cannot know whether the queue already owns the work.
        const claim = await owned.compareAndApply(key, current.comparison, {
          operation: "update",
          action: "set",
          value: { ...row, status: "failed", dispatchPending: true },
        });
        if (claim.status !== "applied") {
          return;
        }
        const claimed = await owned.observe(key);
        if (
          claimed.value?.id !== id ||
          claimed.value.status !== "failed" ||
          claimed.value.dispatchPending !== true ||
          !(await stillNeeded(claimed.comparison))
        ) {
          return;
        }
        prepared.guard();
        const receipt = enqueueSessionEventForHost(continuationMessage(wake), {
          source: "plugin",
          sourceTurnId: id,
          agentId,
          sessionKey,
          expectedTarget: prepared.target,
          deliver: false,
          suppressErrorDelivery: true,
          assertAcceptanceCurrent: prepared.guard,
          assertCurrent: prepared.guard,
          abortSignal: clock.signal,
        });
        const accepted = await receipt.accepted;
        prepared.guard();
        const result = await owned.compareAndApply(key, claimed.comparison, {
          operation: "update",
          action: "set",
          value: { ...row, status: accepted.ok ? "accepted" : "failed" },
        });
        if (result.status === "conflict" && !accepted.ok) {
          return;
        }
        if (!accepted.ok) {
          throw new Error("Managed continuation was refused by the owner queue");
        }
        const outcome = await receipt.settled;
        if (outcome.status !== "completed" && !outcome.previouslyCommitted) {
          const failed = await receipts.observe(key);
          if (failed.value?.id === id && failed.value.status === "accepted") {
            await receipts.compareAndApply(key, failed.comparison, {
              operation: "update",
              action: "set",
              value: { ...row, status: "failed" },
            });
          }
          throw new Error("Accepted managed continuation did not complete");
        }
      } finally {
        prepared.release();
      }
    } finally {
      inFlight.delete(id);
    }
  }
  function arm(key: string, row: Receipt) {
    bound.assertCurrent();
    runInDetachedAsyncContext(() =>
      clock.schedule({
        id: "managed-task:" + key,
        atMs: row.at,
        run: async () => {
          try {
            await fire(key, row.id);
          } catch (error) {
            options.reportFailure(error);
          }
        },
      }),
    );
  }
  return {
    async recover() {
      const entries = await receipts.entries();
      for (const { key, value } of entries) {
        checkRow(key, value);
        if (value.status === "pending") {
          arm(key, value);
        } else if (value.dispatchPending) {
          options.reportFailure(
            new Error(`Managed continuation ${value.id} requires reconciliation`),
          );
        }
      }
    },
    async schedule(input: NonNullable<ReturnType<typeof decodeContinuation>>) {
      const { sessionKey, agentId, wake, tag, delayMs } = input;
      const prepared = await prepareOwner(bound, admission, sessionKey, agentId, wake);
      if (!prepared) {
        throw new Error("Stale managed continuation");
      }
      try {
        const { binding, guard } = prepared;
        const id = eventId(binding, wake);
        const key = slot(sessionKey, tag);
        const owned = store(guard);
        const observation = await owned.observe(key);
        let row = observation.value;
        if (row) {
          checkRow(key, row);
          if (
            row.wake.flowId !== wake.flowId ||
            row.binding !== binding ||
            row.wake.expectedRevision > wake.expectedRevision ||
            (row.wake.expectedRevision === wake.expectedRevision && row.id !== id)
          ) {
            throw new Error("Managed continuation identity conflict");
          }
        }
        if (!row || row.id !== id) {
          row = {
            sessionKey,
            agentId,
            wake,
            binding,
            id,
            status: "pending",
            at: clock.now() + delayMs,
          };
          checkRow(key, row);
          if (!(await prepared.currentFlow())) {
            throw new Error("Managed continuation revision changed");
          }
          const result = await owned.compareAndApply(key, observation.comparison, {
            operation: "update",
            action: "set",
            value: row,
          });
          if (result.status !== "applied") {
            throw new Error("Managed continuation reservation changed");
          }
        }
        guard();
        if (row.status === "failed") {
          throw new Error("Managed continuation requires reconciliation");
        }
        if (row.status === "pending") {
          arm(key, row);
        }
        return { id, pluginId: continuationPluginId, sessionKey, kind: "session-turn" };
      } finally {
        prepared.release();
      }
    },
    async clear(sessionKey: string, tag: string) {
      const key = slot(sessionKey, tag);
      const observed = await receipts.observe(key);
      const row = observed.value;
      if (!row) {
        return { removed: 0, failed: 0 };
      }
      checkRow(key, row);
      // The publisher clears before scheduling. Keep a still-current receipt
      // until a verified replacement exists, including across a restart.
      const prepared = await prepareOwner(bound, admission, sessionKey, row.agentId, row.wake);
      if (prepared) {
        prepared.release();
        return { removed: 0, failed: 0 };
      }
      const result = await receipts.compareAndApply(key, observed.comparison, {
        operation: "delete",
        action: "delete",
      });
      return { removed: result.status === "applied" ? 1 : 0, failed: 0 };
    },
  };
}

/** One service per published registry. No activation or operator source is installed by default. */
export function createGatewayManagedTaskContinuations(
  options: Options,
): ManagedContinuationService & {
  start(): Promise<void>;
  stop(): Promise<void>;
} {
  const clock = options.scheduler.scope();
  let bound: Bound | undefined;
  let queue: ReturnType<typeof openQueue> | undefined;
  const active = () => {
    clock.signal.throwIfAborted();
    if (!queue) {
      throw new Error("Managed continuation service is unavailable");
    }
    return queue;
  };
  return {
    bind(record, tasks, assertCurrent) {
      if (record.origin !== "config" || record.id !== continuationPluginId) {
        return undefined;
      }
      if (bound) {
        throw new Error("Managed continuation already bound");
      }
      bound = { record, tasks, assertCurrent };
      return {
        async schedule(request) {
          const input = decodeContinuation(request);
          return input && runInDetachedAsyncContext(() => active().schedule(input));
        },
        async clear({ sessionKey, tag }) {
          return tag.startsWith("mprl-")
            ? runInDetachedAsyncContext(() => active().clear(sessionKey, tag))
            : undefined;
        },
      };
    },
    async start() {
      if (!bound || queue) {
        throw new Error("Expected one managed continuation registration");
      }
      const selected = bound;
      const { record } = selected;
      const admission = options.verifyPackage(record);
      if (
        !admission ||
        admission.runtimeSha256 !== continuationRuntimeDigest ||
        !admission.sourceDigest
      ) {
        throw new Error("Managed continuation package verification failed");
      }
      const digest = admission.sourceDigest;
      const assertCurrent = () => {
        clock.signal.throwIfAborted();
        selected.assertCurrent();
        admission.assertCurrent();
        if (
          !record.enabled ||
          record.status !== "loaded" ||
          record.origin !== "config" ||
          record.id !== continuationPluginId ||
          record.packageName !== "@fr-meyer/openclaw-mergeguez-pr-lifecycle" ||
          record.packageVersion !== "0.1.1" ||
          getPluginInstanceSourceDigest(record) !== digest ||
          admission.sourceDigest !== digest ||
          admission.runtimeSha256 !== continuationRuntimeDigest
        ) {
          throw new Error("Managed continuation plugin is no longer current");
        }
      };
      assertCurrent();
      const pending = openQueue(options, { ...selected, assertCurrent }, admission, clock);
      try {
        await pending.recover();
        assertCurrent();
        queue = pending;
      } catch (error) {
        await clock.stop();
        throw error;
      }
    },
    async stop() {
      await clock.stop();
    },
  };
}
