// A rejected native acknowledgement deliberately retains custody for this process.
import assert from "node:assert/strict";
import { prepareCronExecHostPolicyUse } from "../../src/infra/exec-approvals-cron-policy.js";
import {
  loadExecApprovalsReadOnlyAsync,
  updateExecApprovalsForMaintenance,
} from "../../src/infra/exec-approvals-store.js";
import { StateDatabaseCustodyRetainedError } from "../../src/state/openclaw-state-db-async-lifecycle.js";
import {
  closeOpenClawStateDatabaseAsync,
  openOpenClawStateDatabase,
} from "../../src/state/openclaw-state-db.js";
import { captureOpenClawStateWorkerContext } from "../../src/state/openclaw-state-worker-context.js";

const root = process.argv[2];
assert.ok(root && process.env.OPENCLAW_STATE_DIR === root);
const env = { OPENCLAW_STATE_DIR: root };
openOpenClawStateDatabase({ env });
const policy = await prepareCronExecHostPolicyUse(captureOpenClawStateWorkerContext({ env }), {
  agentId: "main",
  security: "allowlist",
  ask: "on-miss",
});
const acknowledgement = Promise.withResolvers<void>();
const deny = () =>
  updateExecApprovalsForMaintenance((file) => ({ ...file, defaults: { security: "deny" } }));
let launches = 0;
policy.initiate(() => {
  launches += 1;
}, acknowledgement.promise);
policy.release();
assert.equal(launches, 1);
assert.throws(deny, /native launch acknowledgement is pending/);
assert.notEqual(
  updateExecApprovalsForMaintenance((file) => ({
    ...file,
    socket: { path: "/synthetic-metadata" },
  })),
  null,
);
assert.notEqual((await loadExecApprovalsReadOnlyAsync({ env })).defaults?.security, "deny");

const unknown = new Error("synthetic native outcome unknown");
acknowledgement.reject(unknown);
await assert.rejects(acknowledgement.promise, (cause) => cause === unknown);
assert.throws(deny, /native launch acknowledgement is pending/);
await assert.rejects(
  closeOpenClawStateDatabaseAsync(),
  (error) => error instanceof StateDatabaseCustodyRetainedError && error.cause === unknown,
);
assert.throws(deny);
process.stdout.write("policy custody retained\n");
