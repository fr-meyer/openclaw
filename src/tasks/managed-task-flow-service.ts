import type { PluginRecord } from "../plugins/registry-types.js";
import type { ManagedTaskFlowExecute } from "./managed-task-flow-contract.js";
import {
  createManagedTaskFlowHost,
  type ManagedTaskFlowSessionAuthority,
} from "./managed-task-flow-host.js";
import type { ManagedFlowNativeKillClaim } from "./managed-task-flow-kill-claim.worker.js";
import { issueManagedDispatch } from "./managed-task-flow-launch.js";

type Host = Parameters<typeof createManagedTaskFlowHost>[0];
/** Supplied only by a trusted deployment owner. Never reconstructed from plugin config or a session key. */
export type ManagedTaskService = {
  admit(record: PluginRecord):
    | {
        assertCurrent(): void;
        bindSessionAuthority: Host["bindSessionAuthority"];
        execute: ManagedTaskFlowExecute;
        cancel: (
          claim: ManagedFlowNativeKillClaim,
          assertCurrent: () => void,
        ) => Promise<{ cancelled: boolean }>;
      }
    | undefined;
};

export function bindManagedTaskController(
  service: ManagedTaskService,
  record: PluginRecord,
  assertRuntimeCurrent: () => void,
) {
  const selected = service.admit(record);
  if (!selected) {
    return undefined;
  }
  const admission = selected;
  const controllerId = record.id + "/v1";
  function assertCurrent() {
    assertRuntimeCurrent();
    admission.assertCurrent();
  }
  function open() {
    assertCurrent();
    // Each published binding closes independently. Mergeguez opens several
    // run ledgers while holding its original flow binding.
    return createManagedTaskFlowHost({
      assertCurrent,
      bindSessionAuthority(input, kind) {
        const authority = admission.bindSessionAuthority(input, kind);
        if (authority.controllerId !== controllerId || authority.ownerKey !== input.sessionKey) {
          throw new Error("Managed binding does not match its admitted plugin and session");
        }
        return authority;
      },
      execute: (command, authority) => admission.execute(command, authority),
      async captureNativeLaunch(authority, input) {
        const { ownerKey } = authority;
        const { flowId, expectedRevision: revision, childSessionKey } = input;
        const ensure = () => {
          assertCurrent();
          authority.assertCurrent();
        };
        const flow = await admission.execute(
          { type: "tasks.managedFlows.get", input: { flowId, controllerId, ownerKey } },
          { assertCurrent: ensure },
        );
        ensure();
        if (
          !flow ||
          flow.flowId !== flowId ||
          flow.revision !== revision ||
          flow.status !== "running" ||
          flow.ownerKey !== ownerKey ||
          flow.controllerId !== controllerId ||
          flow.cancelRequestedAt != null ||
          !childSessionKey ||
          childSessionKey.trim() !== childSessionKey ||
          childSessionKey === ownerKey
        ) {
          throw new Error("Managed launch reservation changed");
        }
        return issueManagedDispatch({
          claim: { flowId, revision, childSessionKey, ownerKey, controllerId },
          assertCurrent: ensure,
        });
      },
      async cancel(authority: ManagedTaskFlowSessionAuthority, { taskId, expectedFlow }) {
        const { ownerKey } = authority;
        const { flowId, revision } = expectedFlow;
        const ensure = () => {
          assertCurrent();
          authority.assertCurrent();
        };
        const task = await admission.execute(
          {
            type: "tasks.runs.get",
            input: { taskId, ownerKey, controllerId, legacyOwnerObservation: false },
          },
          { assertCurrent: ensure },
        );
        ensure();
        if (
          !task ||
          task.id !== taskId ||
          task.observationSource !== "native-subagent" ||
          task.requesterSessionKey !== ownerKey ||
          !task.runId ||
          !task.childSessionKey ||
          !task.generation ||
          task.status !== "running" ||
          !Number.isSafeInteger(task.generation) ||
          task.generation < 1 ||
          task.parentFlowId !== flowId
        ) {
          throw new Error("Managed cancellation requires the original active native worker");
        }
        return admission.cancel(
          {
            flowId,
            revision,
            taskId,
            ownerKey,
            controllerId,
            childSessionKey: task.childSessionKey,
            runId: task.runId,
            generation: task.generation,
          },
          ensure,
        );
      },
    });
  }
  type Input = { sessionKey: string; agentId?: string };
  return {
    authorityVersion: 1,
    availability: { controllerParity: true, canonicalTaskCreate: false, workerLaunch: false },
    managedFlows: { bindSession: (input: Input) => open().managedFlows.bindSession(input) },
    runs: { bindSession: (input: Input) => open().runs.bindSession(input) },
  };
}
