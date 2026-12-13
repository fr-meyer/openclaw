import { readExecRequestOwners, withExecRequestOwners } from "../../infra/exec-request-context.js";
import type { FollowupRun } from "./queue/types.js";
const sourceGuard = Symbol.for("openclaw.hostExecFollowupSourceGuard");
function readSourceGuard(queued: object): (() => void) | undefined {
  if (!(sourceGuard in queued)) {
    return undefined;
  }
  const guard = queued[sourceGuard];
  if (typeof guard !== "function") {
    throw new Error("Exec follow-up source custody is malformed");
  }
  return () => {
    guard();
  };
}
export function installExecFollowupSourceGuard<T extends object>(queued: T, guard: () => void): T {
  return Object.assign(queued, { [sourceGuard]: guard });
}
/** Preserve host custody through the same native overflow-summary/collect builders. */
export function carryExecFollowupMetadata<T extends object>(
  sources: readonly FollowupRun[],
  target: T,
): T {
  const checks = sources
    .map(readSourceGuard)
    .filter((check): check is () => void => Boolean(check));
  const owners = [...new Set(sources.flatMap((item) => readExecRequestOwners(item) ?? []))];
  const result = withExecRequestOwners(target, owners);
  if (checks.length) {
    Object.assign(result, {
      [sourceGuard]: () => {
        for (const check of checks) {
          check();
        }
      },
      disableCollectBatching: true,
    });
  }
  return result;
}
export function assertExecFollowupCurrent(queued: FollowupRun): void {
  readSourceGuard(queued)?.();
}
export function execFollowupSourceRefused(queued: FollowupRun): boolean {
  try {
    assertExecFollowupCurrent(queued);
    return false;
  } catch {
    return true;
  }
}
