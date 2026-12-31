import type { SessionStateNotice } from "../../../sessions/session-state-events.kernel.js";
import type { SessionStateEventWrite } from "../../../sessions/session-state-events.worker-contract.js";
import type { SubagentRunSqliteRow } from "./subagent-registry.store.row.js";
import type { SubagentRunRecord } from "./subagent-registry.types.js";

export type SubagentRegistryWrite = {
  managedFlow?:
    | {
        kind: "launch";
        claim: import("../../../tasks/managed-task-flow-kill-claim.worker.js").ManagedFlowNativeLaunchClaim;
        runId: string;
      }
    | {
        kind: "cancel";
        claim: import("../../../tasks/managed-task-flow-kill-claim.worker.js").ManagedFlowNativeKillClaim;
      };
  writeId: string;
  values: readonly SubagentRunSqliteRow[];
  deleteRunIds: readonly string[];
  removalReason?: string;
  terminalRows?: ReadonlyMap<string, SubagentRunRecord>;
  terminalEvents?: readonly Pick<
    SessionStateEventWrite,
    "event" | "now" | "sessionEntryCurrentSource"
  >[];
};

export type SubagentRegistryWriteReceipt = {
  writeId: string;
  notices: SessionStateNotice[];
};
