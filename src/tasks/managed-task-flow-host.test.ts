import { describe, expect, it, vi } from "vitest";
import { createManagedTaskFlowHost } from "./managed-task-flow-host.js";

function createBoundHost(access: "read" | "control" = "control") {
  const kinds: string[] = [];
  let current = true;
  const execute = vi.fn(async () => {
    throw new Error("unexpected shared-state command");
  });
  const host = createManagedTaskFlowHost({
    assertCurrent: () => {
      if (!current) {
        throw new Error("controller retired");
      }
    },
    bindSessionAuthority: ({ sessionKey }, kind) => {
      kinds.push(kind);
      return {
        ownerKey: sessionKey,
        controllerId: "publisher/v1",
        access,
        legacyOwnerObservation: false,
        assertCurrent: () => {
          if (!current) {
            throw new Error("controller retired");
          }
        },
        assertOwnerSelection: (ownerSessionKeys) => {
          if (ownerSessionKeys.some((key) => key !== sessionKey)) {
            throw new Error("foreign session owner");
          }
        },
      };
    },
    execute,
    cancel: async () => {
      throw new Error("unexpected cancellation");
    },
  });
  return { host, kinds, execute, retire: () => (current = false) };
}

describe("managed TaskFlow host admission", () => {
  it("rejects a different controller and foreign capacity owners before a worker command", async () => {
    const { host, execute } = createBoundHost();
    const flows = host.managedFlows.bindSession({ sessionKey: "agent:main:publisher" });
    await expect(
      flows.createManaged({ controllerId: "foreign/v1", goal: "publish" }),
    ).rejects.toThrow(/controller differs/u);
    expect(() => flows.capacitySnapshot({ ownerSessionKeys: ["agent:main:foreign"] })).toThrow(
      /foreign session owner/u,
    );
    expect(execute).toHaveBeenCalledTimes(0);
  });

  it("keeps the internal worker grant out of bound mutation inputs", async () => {
    const { host, execute } = createBoundHost();
    const flows = host.managedFlows.bindSession({ sessionKey: "agent:main:publisher" });
    const mutation = { flowId: "f", expectedRevision: 1 };
    const mixed = { ...mutation, nativeWorkerGrant: undefined };
    for (const action of ["setWaiting", "resume", "finish", "fail"] as const) {
      await expect(flows[action](mixed)).rejects.toThrow(/reserved for the host/u);
    }
    expect(execute).not.toHaveBeenCalled();
    await expect(
      flows.setWaiting({ ...mutation, stateJson: { nativeWorkerGrant: null } }),
    ).rejects.toThrow(/unexpected shared-state command/u);
    expect(execute).toHaveBeenCalledTimes(1);
    await host.close();
  });

  it("rechecks controller authority at asynchronous command dispatch", async () => {
    const { host, execute, retire } = createBoundHost();
    const flows = host.managedFlows.bindSession({ sessionKey: "agent:main:publisher" });
    const pending = flows.list();
    retire();
    await expect(pending).rejects.toThrow(/controller retired/u);
    expect(execute).toHaveBeenCalledTimes(0);
  });

  it("revokes bound access synchronously on close", async () => {
    const { host, execute } = createBoundHost();
    const runs = host.runs.bindSession({ sessionKey: "agent:main:publisher" });
    const closed = host.close();
    await expect(runs.list()).rejects.toThrow(/host is closed/u);
    await closed;
    expect(execute).toHaveBeenCalledTimes(0);
  });
});

it("separates flow and run access and rejects read-only control before dispatch", async () => {
  const { host, kinds, execute } = createBoundHost("read");
  const sessionKey = "agent:main:publisher";
  const flows = host.managedFlows.bindSession({ sessionKey });
  const runs = host.runs.bindSession({ sessionKey });
  expect(kinds).toEqual(["flow", "run"]);
  await expect(
    flows.createManaged({ controllerId: "publisher/v1", goal: "change" }),
  ).rejects.toThrow(/read-only/u);
  await expect(flows.finish({ flowId: "f", expectedRevision: 1 })).rejects.toThrow(/read-only/u);
  await expect(
    flows.captureNativeLaunch({
      flowId: "f",
      expectedRevision: 1,
      childSessionKey: "agent:child:task",
    }),
  ).rejects.toThrow(/read-only/u);
  await expect(
    runs.cancel({ taskId: "t", expectedFlow: { flowId: "f", revision: 1 } }),
  ).rejects.toThrow(/read-only/u);
  expect(execute).toHaveBeenCalledTimes(0);
  await expect(runs.list()).rejects.toThrow(/unexpected shared-state command/u);
  expect(execute).toHaveBeenCalledTimes(1);
  await host.close();
});
