import { createSqliteWorkerWriteAdmission } from "../infra/sqlite-worker-store.js";
import { executeExistingOpenClawStateRead } from "../state/openclaw-state-db-readonly.js";
import type { OpenClawStateWorkerContext } from "../state/openclaw-state-worker-context.types.js";
import type { OpenClawStateWorkerOperations } from "../state/openclaw-state-worker-contract.js";
import { runOpenClawStateWorkerOperation } from "../state/openclaw-state-worker-store.js";
import {
  isManagedTaskFlowObservation,
  type ManagedTaskFlowWorkerOperations,
  type ManagedTaskFlowExecute,
} from "./managed-task-flow-contract.js";

type Operations = ManagedTaskFlowWorkerOperations;
type Handlers = {
  [K in keyof Operations]: (
    input: Operations[K]["input"],
    assertCurrent: () => void,
  ) => Promise<Operations[K]["output"]>;
};

export function createManagedTaskFlowExecute(
  context: OpenClawStateWorkerContext,
): ManagedTaskFlowExecute {
  const source = { path: context.admission.databasePath };
  const options = { context, current: true };
  function write<K extends Extract<keyof OpenClawStateWorkerOperations, `managedTasks.${string}`>>(
    type: K,
    input: OpenClawStateWorkerOperations[K]["input"],
    assertCurrent: () => void,
  ) {
    return runOpenClawStateWorkerOperation(context, (scope) => scope.execute({ type, input }), {
      assertCurrent,
      createAdmission: createSqliteWorkerWriteAdmission(assertCurrent, [source.path]),
    });
  }
  const handlers: Handlers = {
    "tasks.managedFlows.capacitySnapshot": async (input) => {
      const reply = await executeExistingOpenClawStateRead(
        source,
        { type: "managedTasks.capacitySnapshot", input },
        options,
      );
      if (!reply) {
        throw new Error("Managed task state unavailable");
      }
      return reply.value;
    },
    "tasks.managedFlows.get": async (input) => {
      // A stale worker must reject the scoped operation instead of ignoring its extra fields.
      const reply =
        input.reportScope === undefined
          ? await executeExistingOpenClawStateRead(
              source,
              { type: "managedTasks.get", input },
              options,
            )
          : await executeExistingOpenClawStateRead(
              source,
              { type: "managedTasks.observeReport", input },
              options,
            );
      if (!reply) {
        throw new Error("Managed task state unavailable");
      }
      return reply.value;
    },
    "tasks.managedFlows.list": async (input) => {
      const reply = await executeExistingOpenClawStateRead(
        source,
        { type: "managedTasks.list", input },
        options,
      );
      if (!reply) {
        throw new Error("Managed task state unavailable");
      }
      return reply.value;
    },
    "tasks.runs.get": async (input) => {
      const reply = await executeExistingOpenClawStateRead(
        source,
        { type: "managedTasks.getRun", input },
        options,
      );
      if (!reply) {
        throw new Error("Managed task state unavailable");
      }
      return reply.value;
    },
    "tasks.runs.list": async (input) => {
      const reply = await executeExistingOpenClawStateRead(
        source,
        { type: "managedTasks.listRuns", input },
        options,
      );
      if (!reply) {
        throw new Error("Managed task state unavailable");
      }
      return reply.value;
    },
    "tasks.managedFlows.create": (input, guard) => write("managedTasks.create", input, guard),
    "tasks.managedFlows.reserve": (input, guard) => write("managedTasks.reserve", input, guard),
    "tasks.managedFlows.mutate": (input, guard) => write("managedTasks.mutate", input, guard),
  };
  return async <K extends keyof Operations>(
    command: { type: K; input: Operations[K]["input"] },
    authority: { assertCurrent(): void },
  ) => {
    const assertCurrent = () => {
      context.admission.assertCurrent();
      authority.assertCurrent();
    };
    assertCurrent();
    const result = await handlers[command.type](command.input, assertCurrent);
    if (isManagedTaskFlowObservation(command.type, result)) {
      assertCurrent();
    }
    return result;
  };
}
