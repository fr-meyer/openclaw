import { sha256StableValue } from "@openclaw/normalization-core/node-crypto";
import type { RecoveryCleanupReport } from "./doctor-session-sqlite-recovery-inventory.js";

export function recoveryCleanupSelection(report: RecoveryCleanupReport): string {
  return sha256StableValue({
    stateDir: report.stateDir,
    candidates: report.artifacts.filter((item) => item.outcome === "candidate"),
  }).digest;
}
