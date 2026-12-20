import { expect, it, vi } from "vitest";
import { nextEventLoopTurn, withinTest } from "../../test/helpers/promise.js";
import { PreparedModelRuntimeOwnerNotPublishedError } from "./prepared-model-runtime.errors.js";
import { PreparedReplyDispatchPublicationOwner } from "./prepared-reply-dispatch-runtime.js";

it("keeps dispatch waiting while degraded startup still owns publication", async ({ signal }) => {
  let startupPending = true;
  const ensureReady = vi.fn(async () => {});
  const retainOwner = vi.fn(() => {
    throw new Error("An unpublished agent has no runtime to retain");
  });
  const publication = new PreparedReplyDispatchPublicationOwner({
    retainOwner,
    isGatewayLifecycleActive: () => true,
    getConfiguredOwner: () => undefined,
    getPendingReplacement: () => undefined,
    isStartupPending: () => startupPending,
    ensureReady,
  });
  const cancelled = new AbortController();
  const waiting = new AbortController();
  const resultFor = (caller: AbortController) =>
    publication
      .load({ agentId: "held", abortSignal: caller.signal })
      .catch((error: unknown) => error);
  const cancelledResult = resultFor(cancelled);
  const waitingResult = resultFor(waiting);
  const cancelledSettled = vi.fn();
  const waitingSettled = vi.fn();
  void cancelledResult.then(cancelledSettled);
  void waitingResult.then(waitingSettled);

  try {
    await nextEventLoopTurn();
    expect(ensureReady).toHaveBeenCalledTimes(2);
    expect(cancelledSettled).not.toHaveBeenCalled();
    expect(waitingSettled).not.toHaveBeenCalled();

    const reason = new Error("Synthetic caller cancelled");
    cancelled.abort(reason);
    expect(await withinTest(cancelledResult, signal)).toMatchObject({
      name: "AbortError",
      cause: reason,
    });
    expect(waitingSettled).not.toHaveBeenCalled();

    startupPending = false;
    publication.clear();
    expect(await withinTest(waitingResult, signal)).toBeInstanceOf(
      PreparedModelRuntimeOwnerNotPublishedError,
    );
    expect(retainOwner).not.toHaveBeenCalled();
  } finally {
    cancelled.abort();
    waiting.abort();
    startupPending = false;
    publication.clear();
    await withinTest(Promise.all([cancelledResult, waitingResult]), signal);
  }
});
