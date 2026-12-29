import type { ManagedFlowNativeLaunchClaim } from "./managed-task-flow-kill-claim.worker.js";

// Never serialize the dispatch capability. A cloned object, a wire argument or a
// second invocation must not bind a different worker to an existing reservation.
export type ManagedDispatch = {
  claim: Readonly<ManagedFlowNativeLaunchClaim>;
  assertCurrent(): void;
  acceptedRunId?: string;
};
const launches = new WeakMap<object, ManagedDispatch>();

export function issueManagedDispatch(dispatch: ManagedDispatch): object {
  dispatch.assertCurrent();
  const key = Object.freeze({});
  launches.set(key, {
    claim: Object.freeze({ ...dispatch.claim }),
    assertCurrent: dispatch.assertCurrent.bind(dispatch),
  });
  return key;
}

export function takeManagedDispatch(
  params: { sessionKey: string },
  pluginId: string | undefined,
): ManagedDispatch | undefined {
  if (!("managedFlowLaunch" in params)) {
    return undefined;
  }
  const key = params.managedFlowLaunch;
  const dispatch = key && typeof key === "object" ? launches.get(key) : undefined;
  if (!dispatch || !key || typeof key !== "object") {
    throw new Error("Managed launch is absent, foreign or already consumed");
  }
  launches.delete(key);
  dispatch.assertCurrent();
  if (
    !pluginId ||
    dispatch.claim.controllerId !== pluginId + "/v1" ||
    dispatch.claim.childSessionKey !== params.sessionKey
  ) {
    throw new Error("Managed launch does not belong to this plugin and worker");
  }
  return dispatch;
}
