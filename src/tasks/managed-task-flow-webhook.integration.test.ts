import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { expect, it, vi } from "vitest";
import {
  closeOpenClawStateDatabaseAsync,
  openOpenClawStateDatabase,
} from "../state/openclaw-state-db.js";
import { captureOpenClawStateWorkerContext } from "../state/openclaw-state-worker-context.js";
import { createManagedTaskFlowHost } from "./managed-task-flow-host.js";
import { createManagedTaskFlowExecute } from "./managed-task-flow-transport.js";
import { bindWebhookOperations } from "./managed-task-flow-webhook.js";

it("reconciles a lost reply, simultaneous creates and a terminal replay after reopen", async () => {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), "openclaw-webhook-"));
  vi.stubEnv("OPENCLAW_STATE_DIR", temp);
  const ownerKey = "agent:main:webhook",
    controllerId = "webhook/v1";
  const session = { sessionKey: ownerKey };
  const delivery = { sender: "qa", routeId: "review", deliveryId: "event-1" };
  let lost = true;
  function open() {
    const context = captureOpenClawStateWorkerContext({ path: openOpenClawStateDatabase().path });
    const execute = createManagedTaskFlowExecute(context);
    const assertCurrent = () => context.admission.assertCurrent();
    const deny = async (): Promise<never> => {
      throw new Error("No native worker granted");
    };
    const host = createManagedTaskFlowHost({
      assertCurrent,
      bindSessionAuthority: () => ({
        ownerKey,
        controllerId,
        assertCurrent,
        access: "control",
        legacyOwnerObservation: false,
        assertOwnerSelection: () => {},
      }),
      async execute(command, admission) {
        const result = await execute(command, admission);
        if (command.type === "tasks.managedFlows.create" && lost) {
          lost = false;
          throw new Error("Reply lost after commit");
        }
        return result;
      },
      cancel: deny,
    });
    const binding = {
      ownerKey,
      controllerId,
      flows: host.managedFlows.bindSession(session),
      runs: host.runs.bindSession(session),
      extension: {
        ownerKey,
        controllerId,
        assertCurrent,
        recordRun: deny,
        requestCancel: deny,
        cancel: deny,
      },
      summarize: (tasks: unknown[]) => tasks.length,
      delivery,
    };
    return { host, binding, api: bindWebhookOperations(binding) };
  }
  try {
    const input = { controllerId, goal: "Observe only", stateJson: { a: 1, b: "two" } };
    const first = open();
    await expect(first.api.tryCreateManaged(input)).rejects.toThrow("Reply lost after commit");
    const rows = await first.api.list();
    expect(rows).toHaveLength(1);
    const firstRow = rows[0];
    if (!firstRow) {
      throw new Error("Missing first flow");
    }
    const { flowId } = firstRow;
    await first.host.close();
    await closeOpenClawStateDatabaseAsync();
    const next = open();
    const replies = await Promise.all([
      next.api.tryCreateManaged(input),
      next.api.tryCreateManaged({ ...input, stateJson: { b: "two", a: 1 } }),
    ]);
    for (const reply of replies) {
      expect(reply).toMatchObject({ flowId, deduplicated: true, status: "queued" });
    }
    await expect(
      next.api.tryCreateManaged({ ...input, goal: "Conflicting event" }),
    ).rejects.toThrow(/delivery identity conflict/);
    expect(await next.api.finish({ flowId, expectedRevision: 0 })).toMatchObject({ applied: true });
    expect(await next.api.tryCreateManaged(input)).toMatchObject({
      flowId,
      deduplicated: true,
      status: "succeeded",
    });
    expect(await next.api.list()).toHaveLength(1);
    const other = bindWebhookOperations({
      ...next.binding,
      delivery: { ...delivery, sender: "other" },
    });
    expect((await other.tryCreateManaged(input)).flowId === flowId).toBe(false);
    expect(await next.api.runTask({ flowId, task: "unknown", runtime: "subagent" })).toMatchObject({
      created: false,
      found: true,
    });
    await expect(
      next.api.runTask({ flowId, task: "forbidden", runtime: "subagent", runId: "no-grant" }),
    ).rejects.toThrow("No native worker granted");
    expect(() =>
      bindWebhookOperations({ ...next.binding, delivery: { ...delivery, deliveryId: "" } }),
    ).toThrow("Incomplete webhook delivery identity");
    expect(() => bindWebhookOperations({ ...next.binding, ownerKey: "different" })).toThrow(
      "Incomplete scoped webhook owner",
    );
    expect(await next.api.list()).toHaveLength(2);
    await next.host.close();
    await expect(next.api.tryCreateManaged(input)).rejects.toThrow(/closed/);
  } finally {
    await closeOpenClawStateDatabaseAsync();
    vi.unstubAllEnvs();
    await fs.rm(temp, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});
