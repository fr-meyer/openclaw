import {
  fetchWithSsrFGuard,
  fetchWithSsrFGuardAndRequiredBody,
  type GuardedFetchOptions,
  type GuardedFetchResult,
} from "../infra/net/fetch-guard.js";
import { PinnedDispatcherPool } from "../infra/net/pinned-dispatcher-pool.js";
import { setProviderTransportDispatcherPoolActive } from "./provider-runtime-lifecycle.js";

let activePool: PinnedDispatcherPool | undefined;

type ProviderHttpGuardOptions = Omit<GuardedFetchOptions, "dispatcherPool">;

function withProviderDispatcherPool(options: ProviderHttpGuardOptions): GuardedFetchOptions {
  return {
    ...options,
    outboundHttpFamily: options.outboundHttpFamily ?? "provider",
    dispatcherPool: getProviderTransportDispatcherPool(),
  };
}

/** Reuse provider connections without exposing their lifecycle-owned pool to callers. */
export function fetchWithProviderHttpGuard(
  options: ProviderHttpGuardOptions,
): Promise<GuardedFetchResult> {
  return fetchWithSsrFGuard(withProviderDispatcherPool(options));
}

/** Use the same leased provider connection and verify the final body before each send. */
export function fetchWithProviderHttpGuardAndRequiredBody(
  options: ProviderHttpGuardOptions,
  assertFinalBody: Parameters<typeof fetchWithSsrFGuardAndRequiredBody>[1],
): Promise<GuardedFetchResult> {
  return fetchWithSsrFGuardAndRequiredBody(withProviderDispatcherPool(options), assertFinalBody);
}

/** Returns the current process-lifecycle provider dispatcher pool generation. */
function getProviderTransportDispatcherPool(): PinnedDispatcherPool {
  if (!activePool) {
    activePool = new PinnedDispatcherPool();
    setProviderTransportDispatcherPoolActive(true);
  }
  return activePool;
}

/** Closes the current generation while allowing an in-process Gateway restart to create another. */
export async function closeProviderTransportDispatcherPool(): Promise<void> {
  const pool = activePool;
  if (pool) {
    await pool.closeAll();
    if (activePool === pool) {
      activePool = undefined;
      setProviderTransportDispatcherPoolActive(false);
    }
  }
}
