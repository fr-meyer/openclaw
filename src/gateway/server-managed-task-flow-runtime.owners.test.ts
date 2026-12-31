import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { PluginRecord } from "../plugins/registry-types.js";
import {
  closeOpenClawStateDatabaseAsync,
  openOpenClawStateDatabase,
} from "../state/openclaw-state-db.js";
import { captureOpenClawStateWorkerContext } from "../state/openclaw-state-worker-context.js";
import { bindManagedTaskController } from "../tasks/managed-task-flow-service.js";
import { createGatewayManagedTaskService } from "./managed-task-service.js";

const ownerKey = "agent:main:publisher";
const legacyKey = "agent:main:legacy";
const repoKey = "agent:main:repo-owner";
const record = { id: "publisher" } as PluginRecord;
let dir: string;
beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), "managed-scope-"));
  vi.stubEnv("OPENCLAW_STATE_DIR", dir);
});
afterEach(async () => {
  await closeOpenClawStateDatabaseAsync();
  vi.unstubAllEnvs();
  await fs.rm(dir, { recursive: true, force: true, maxRetries: 5 });
});
function setup(config: Record<string, unknown>, legacy = false, reporting = false) {
  let current = true;
  const context = captureOpenClawStateWorkerContext({ path: openOpenClawStateDatabase().path });
  function assertCurrent() {
    if (!current) {
      throw new Error("retired publisher");
    }
  }
  const service = createGatewayManagedTaskService((candidate) =>
    candidate === record
      ? {
          context,
          config: { plugins: { entries: { publisher: { config } } } },
          assertCurrent,
          bindSessionAuthority({ sessionKey }, kind) {
            return {
              access: reporting ? "report" : kind === "run" ? "read" : "control",
              ...(reporting
                ? {
                    report: {
                      flowId: "assigned",
                      expectedRevision: 1,
                      worker: {
                        childSessionKey: "agent:worker:subagent:one",
                        runId: "worker",
                        taskId: "task",
                        generation: 1,
                      },
                      accepts: () => false,
                    },
                  }
                : {}),
              ownerKey: sessionKey,
              controllerId: "publisher/v1",
              assertCurrent,
              legacyOwnerObservation: legacy,
              assertOwnerSelection(keys) {
                if (keys.includes(legacyKey)) {
                  throw new Error("outside caller scope");
                }
              },
            };
          },
        }
      : undefined,
  );
  const controller = bindManagedTaskController(service, record, assertCurrent);
  if (!controller) {
    throw new Error("Expected admitted publisher");
  }
  return {
    service,
    controller,
    retire: () => {
      current = false;
    },
  };
}
const roster = {
  ownerSessionKey: ownerKey,
  legacyOwnerSessionKeys: [legacyKey],
  repositories: { "example/repo": { ownerSessionKey: repoKey } },
};
it("requires the admitted plugin instance and a configured owner for every binding", () => {
  const { service, controller } = setup(roster);
  expect(service.admit({ ...record })).toBeUndefined();
  expect(() => controller.managedFlows.bindSession({ sessionKey: "agent:main:other" })).toThrow(
    /canonical bound set/u,
  );
  expect(() => setup({}).controller.runs.bindSession({ sessionKey: ownerKey })).toThrow(
    /no configured owner/u,
  );
  expect(() => setup(roster, true).controller.runs.bindSession({ sessionKey: ownerKey })).toThrow(
    /scoped owner/u,
  );
});
it("keeps authenticated reporting separate from configured owner control and run access", async () => {
  const { controller, retire } = setup(roster, false, true);
  const session = { sessionKey: ownerKey };
  expect(() => controller.managedFlows.bindSession({ sessionKey: "agent:main:other" })).toThrow(
    /canonical bound set/u,
  );
  expect(() => controller.runs.bindSession(session)).toThrow(/dedicated flow/u);
  const flows = controller.managedFlows.bindSession(session);
  try {
    await expect(flows.get("other")).resolves.toBeUndefined();
    await expect(flows.list()).rejects.toThrow(/cannot control/u);
    await expect(flows.get("assigned")).resolves.toBeUndefined();
    await expect(flows.finish({ flowId: "assigned", expectedRevision: 1 })).rejects.toThrow(
      /exact current/u,
    );
    retire();
    await expect(flows.get("assigned")).rejects.toThrow(/retired publisher/u);
  } finally {
    await flows.close();
  }
});
it("rejects malformed, oversized and incognito owner rosters", () => {
  for (const keys of [
    [42],
    ["agent:main:dashboard:incognito-secret"],
    Array.from({ length: 65 }, (_, i) => `agent:main:owner-${i}`),
  ]) {
    const { controller } = setup({ ownerSessionKey: ownerKey, legacyOwnerSessionKeys: keys });
    expect(() => controller.managedFlows.bindSession({ sessionKey: ownerKey })).toThrow(
      /malformed|canonical bound set/u,
    );
  }
});
it("intersects repository owners with the authenticated caller scope", async () => {
  const { controller } = setup(roster);
  const flows = controller.managedFlows.bindSession({ sessionKey: ownerKey });
  const snapshot = await flows.capacitySnapshot({ ownerSessionKeys: [ownerKey, repoKey] });
  expect(new Set(snapshot.ownerSessionKeys)).toEqual(new Set([ownerKey, repoKey]));
  expect(() => flows.capacitySnapshot({ ownerSessionKeys: [ownerKey, legacyKey] })).toThrow(
    /outside caller scope/u,
  );
  expect(() => flows.capacitySnapshot({ ownerSessionKeys: [repoKey] })).toThrow(
    /configured roster/u,
  );
  expect(() =>
    flows.capacitySnapshot({ ownerSessionKeys: [ownerKey, "agent:main:other"] }),
  ).toThrow(/configured roster/u);
  await flows.close();
});
it("preserves read-only run scope and revokes retained controller bindings", async () => {
  const { controller, retire } = setup(roster);
  const flows = controller.managedFlows.bindSession({ sessionKey: ownerKey });
  const runs = controller.runs.bindSession({ sessionKey: ownerKey });
  await expect(runs.list()).resolves.toEqual([]);
  await expect(
    runs.cancel({ taskId: "missing", expectedFlow: { flowId: "missing", revision: 1 } }),
  ).rejects.toThrow(/read-only/u);
  await runs.close();
  await expect(flows.list()).resolves.toEqual([]);
  retire();
  await expect(flows.list()).rejects.toThrow(/retired publisher/u);
  await flows.close();
});
