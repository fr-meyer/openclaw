import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { createManagedTaskFlowExecute } from "../tasks/managed-task-flow-transport.js";
import { closeOpenClawStateDatabaseAsync, openOpenClawStateDatabase } from "./openclaw-state-db.js";
import { captureOpenClawStateWorkerContext } from "./openclaw-state-worker-context.js";

const ownerKey = "agent:main:publisher";
const otherOwnerKey = "agent:main:legacy";
const privateKey = "agent:main:dashboard:incognito-test";
const owner = { ownerKey, controllerId: "mergeguez-pr-lifecycle/v1" };
const taskId = "task-1";
let directory: string;

beforeEach(async () => {
  directory = await fs.mkdtemp(path.join(os.tmpdir(), "openclaw-flow-validation-"));
  vi.stubEnv("OPENCLAW_STATE_DIR", directory);
});
afterEach(async () => {
  await closeOpenClawStateDatabaseAsync();
  vi.unstubAllEnvs();
  await fs.rm(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
});

function openWorker() {
  const context = captureOpenClawStateWorkerContext({ path: openOpenClawStateDatabase().path });
  const execute = createManagedTaskFlowExecute(context);
  const authority = { assertCurrent: () => context.admission.assertCurrent() };
  return { execute, authority };
}

it("accepts a bounded controller observation with an explicitly scoped read", async () => {
  const { execute, authority } = openWorker();
  for (const keys of [
    [ownerKey, otherOwnerKey],
    [ownerKey, ...Array.from({ length: 63 }, (_, index) => `agent:main:owner-${index}`)],
  ]) {
    const result = await execute(
      { type: "tasks.managedFlows.capacitySnapshot", input: { ...owner, ownerSessionKeys: keys } },
      authority,
    );
    expect(result).toEqual({ ownerSessionKeys: keys.toSorted(), flows: [], snapshot: [] });
  }
  await expect(
    execute(
      { type: "tasks.runs.get", input: { ...owner, taskId, legacyOwnerObservation: false } },
      authority,
    ),
  ).resolves.toBeUndefined();
  await expect(
    execute(
      { type: "tasks.runs.list", input: { ...owner, legacyOwnerObservation: false } },
      authority,
    ),
  ).resolves.toEqual([]);
});

it("requires the requester in a bounded set of distinct persistent owners", async () => {
  const { execute, authority } = openWorker();
  for (const keys of [
    [otherOwnerKey],
    [ownerKey, ownerKey],
    [ownerKey, privateKey],
    [ownerKey, "opaque"],
    [ownerKey, null],
    [ownerKey, ...Array.from({ length: 64 }, (_, index) => `agent:main:owner-${index}`)],
    [],
    ownerKey,
    undefined,
  ]) {
    const input = keys === undefined ? owner : { ...owner, ownerSessionKeys: keys };
    // Exercise the runtime checks for malformed serialized input.
    await expect
      .soft(
        execute({ type: "tasks.managedFlows.capacitySnapshot", input: input as never }, authority),
      )
      .rejects.toThrow(/Capacity owner key|Capacity snapshot/);
  }
});

it("rejects missing, private and malformed flow owner identities and missing flow IDs", async () => {
  const { execute, authority } = openWorker();
  await expect
    .soft(execute({ type: "tasks.managedFlows.list", input: null as never }, authority))
    .rejects.toThrow("Managed task read requires an input record");
  await expect
    .soft(
      execute(
        { type: "tasks.runs.get", input: { ...owner, legacyOwnerObservation: false } as never },
        authority,
      ),
    )
    .rejects.toThrow("Task ID");
  for (const key of ["opaque", privateKey, " " + ownerKey, null, undefined]) {
    await expect
      .soft(
        execute(
          { type: "tasks.managedFlows.list", input: { ...owner, ownerKey: key as string } },
          authority,
        ),
      )
      .rejects.toThrow("Flow owner key");
  }
  await expect
    .soft(execute({ type: "tasks.managedFlows.get", input: owner as never }, authority))
    .rejects.toThrow("Flow ID");
});

it("requires an explicit false flag for both native task observation commands", async () => {
  const { execute, authority } = openWorker();
  for (const flag of [undefined, null, 0, "", true, "yes"]) {
    const input = flag === undefined ? owner : { ...owner, legacyOwnerObservation: flag };
    await expect
      .soft(execute({ type: "tasks.runs.get", input: { ...input, taskId } as never }, authority))
      .rejects.toThrow("Unscoped legacy");
    await expect
      .soft(execute({ type: "tasks.runs.list", input: input as never }, authority))
      .rejects.toThrow("Unscoped legacy");
  }
});

it("refuses private writes and preserves a reservation conflict without the requester", async () => {
  const { execute, authority } = openWorker();
  const type = "tasks.managedFlows.create";
  const input = { ...owner, goal: "Check the roster before reservation" };
  await expect
    .soft(execute({ type, input: { ...input, ownerKey: privateKey } }, authority))
    .rejects.toThrow("Flow owner key");
  const flow = await execute({ type, input }, authority);
  const reserve = {
    ...owner,
    flowId: flow.flowId,
    expectedRevision: 0,
    mutation: "resume" as const,
    status: "running" as const,
    capacitySnapshot: { ownerSessionKeys: [otherOwnerKey], flows: [], snapshot: [] },
  };
  await expect(
    execute({ type: "tasks.managedFlows.reserve", input: reserve }, authority),
  ).resolves.toMatchObject({ applied: false, code: "capacity_snapshot_conflict" });
  await expect(
    execute(
      { type: "tasks.managedFlows.get", input: { ...owner, flowId: flow.flowId } },
      authority,
    ),
  ).resolves.toEqual(flow);
});
