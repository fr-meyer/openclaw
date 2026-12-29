import { expect, it, vi } from "vitest";
import { dispatchAndStartWorkboardCards } from "./dispatcher.js";
import { syncWorkboardSubagentEnded } from "./lifecycle-sync.js";
import { createWorkboardSqliteTestStore } from "./test/sqlite-store.js";

const intentRunId = `wb-${"a".repeat(40)}`;
const nextIntent = `wb-${"b".repeat(40)}`;

async function fixture() {
  const store = createWorkboardSqliteTestStore();
  const card = await store.create({
    title: "Dispatch receipt",
    status: "ready",
    workspaceAccess: { unrestricted: true },
  });
  const run = vi.fn().mockResolvedValue({ runId: "assigned-run" });
  const dispatch = (intent = intentRunId) =>
    dispatchAndStartWorkboardCards({
      store,
      subagent: { run },
      options: { cardId: card.id, targetMode: "dispatch", intentRunId: intent },
    });
  const requeue = async () => {
    const claim = (await store.get(card.id))?.metadata?.claim;
    if (claim) {
      await store.releaseClaim(card.id, { token: claim.token });
    }
    await store.move(card.id, "ready", undefined);
  };
  return { store, id: card.id, dispatch, run, requeue };
}

it("refuses an accepted dispatch intent after another launch and an automation edit", async () => {
  const { store, id, dispatch, run, requeue } = await fixture();
  expect((await dispatch()).started).toHaveLength(1);
  await requeue();
  run.mockResolvedValueOnce({ runId: "second-run" });
  expect((await dispatch(nextIntent)).started).toHaveLength(1);
  await requeue();
  await store.update(id, {
    metadata: { automation: { reservedIntentDigests: [] }, attempts: [] },
  });
  const before = await store.get(id);
  expect(before?.metadata?.automation?.reservedIntentDigests).toHaveLength(2);
  expect(JSON.stringify(before)).not.toContain(intentRunId);
  using claim = vi.spyOn(store, "claim");
  await expect(dispatch()).rejects.toThrow("already reserved");
  await expect(dispatch(nextIntent)).rejects.toThrow("already reserved");
  expect(claim).not.toHaveBeenCalled();
  expect(run).toHaveBeenCalledTimes(2);
  await expect(store.get(id)).resolves.toEqual(before);
});

it("keeps an uncertain dispatch reserved after a lost response", async () => {
  const { store, id, dispatch, run, requeue } = await fixture();
  run.mockRejectedValueOnce(new Error("Lost reply"));
  expect((await dispatch()).startFailures).toHaveLength(1);
  await requeue();
  const before = await store.get(id);
  await expect(dispatch()).rejects.toThrow("already reserved");
  await expect(store.get(id)).resolves.toEqual(before);
  expect(run).toHaveBeenCalledTimes(1);
});

it("allows the same intent after an explicit refusal before admission", async () => {
  const { dispatch, run, requeue } = await fixture();
  run.mockRejectedValueOnce(
    Object.assign(new Error("Admission refused"), {
      name: "GatewayClientRequestError",
      gatewayCode: "UNAVAILABLE",
      retryable: true,
      details: { mutationAccepted: false },
    }),
  );
  expect((await dispatch()).startFailures).toHaveLength(1);
  await requeue();
  expect((await dispatch()).started).toHaveLength(1);
  expect(run).toHaveBeenCalledTimes(2);
  expect(run.mock.calls[0]?.[0].idempotencyKey).toBe(run.mock.calls[1]?.[0].idempotencyKey);
});

it.each(["setup", "declined", "uncertain"] as const)(
  "rejects a stale dispatcher at the failure write (%s)",
  async (failure) => {
    let current = true;
    let blockedWrites = 0;
    const store = createWorkboardSqliteTestStore({
      beforeCardWrite: (_id, { card }) => {
        if (card.status === "blocked") {
          blockedWrites += 1;
          current = false;
        }
      },
    });
    const card = await store.create({
      title: "Fenced failure",
      status: "ready",
      workspaceAccess: { unrestricted: true },
    });
    const run = vi.fn(async () => {
      if (failure === "uncertain") {
        // An unknown handoff never reaches a blocked write. Revoke at the lost reply.
        current = false;
      }
      throw failure === "declined"
        ? Object.assign(new Error("Admission refused"), {
            name: "GatewayClientRequestError",
            gatewayCode: "UNAVAILABLE",
            retryable: true,
            details: { mutationAccepted: false },
          })
        : new Error("Lost reply");
    });
    if (failure === "setup") {
      vi.spyOn(store, "buildWorkerContext").mockRejectedValueOnce(new Error("Context unavailable"));
    }
    const dispatch = () =>
      dispatchAndStartWorkboardCards({
        store,
        subagent: { run },
        options: {
          cardId: card.id,
          targetMode: "dispatch",
          intentRunId,
          assertOwnerCurrent: () => {
            if (!current) {
              throw new Error("Requester retired");
            }
          },
        },
      });
    const result = await dispatch();
    expect(current).toBe(false);
    expect(blockedWrites).toBe(failure === "uncertain" ? 0 : 1);
    expect(result.started).toHaveLength(0);
    expect(result.startFailures).toHaveLength(1);
    const saved = await store.get(card.id);
    expect(saved?.status).toBe("running");
    expect(saved?.metadata?.claim).toBeDefined();
    current = true;
    if (failure === "setup") {
      expect(saved?.metadata?.automation?.launch).toBeUndefined();
      expect((await dispatch()).started).toHaveLength(0);
      expect(run).not.toHaveBeenCalled();
    } else {
      expect(saved?.metadata?.automation?.launch?.phase).toBe("prepared");
      expect(saved?.metadata?.automation?.reservedIntentDigests).toHaveLength(1);
      await expect(dispatch()).rejects.toThrow("already reserved");
      expect(run).toHaveBeenCalledOnce();
    }
    await expect(store.get(card.id)).resolves.toEqual(saved);
  },
);

it("retains a lost handoff through recovery, heartbeat and the bound terminal event", async () => {
  const { store, id, dispatch, run } = await fixture();
  run.mockRejectedValueOnce(new Error("Admission reply lost"));
  expect((await dispatch()).startFailures).toHaveLength(1);
  const pending = await store.get(id);
  const launch = pending?.metadata?.automation?.launch;
  const claim = pending?.metadata?.claim;
  if (launch?.phase !== "prepared" || !claim) {
    throw new Error("Expected the original prepared worker and claim.");
  }
  expect(pending?.status).toBe("running");
  expect(
    await store.failPreparedLaunch(id, {
      expectedLaunch: launch,
      admissionUnknown: true,
      failedAt: Date.now(),
      reason: "No session visible after restart",
    }),
  ).toBe(false);
  await expect(dispatch()).rejects.toThrow("already reserved");
  expect((await dispatch(nextIntent)).started).toHaveLength(0);
  expect(run).toHaveBeenCalledOnce();
  await expect(store.get(id)).resolves.toEqual(pending);

  const { requestedSessionKey, provisionalRunId } = launch;
  const progress = await store.heartbeat(id, {
    ownerId: claim.ownerId,
    token: claim.token,
    runId: provisionalRunId,
  });
  const end = (runId: string) =>
    syncWorkboardSubagentEnded({
      store,
      event: {
        targetSessionKey: requestedSessionKey,
        runId,
        endedAt: progress.updatedAt + 1,
        outcome: "ok",
      },
    });
  expect(await end("unrelated")).toBe(0);
  await expect(store.get(id)).resolves.toEqual(progress);
  expect(await end(provisionalRunId)).toBe(1);
  const settled = await store.get(id);
  expect(settled?.status).toBe("review");
  expect(settled?.metadata?.claim).toBeUndefined();
  expect(settled?.metadata?.automation?.reservedIntentDigests).toHaveLength(1);
});

it("retains a lost handoff through the lease grace period without extending it", async () => {
  const { store, id, dispatch, run } = await fixture();
  run.mockRejectedValueOnce(new Error("Reply timed out"));
  expect((await dispatch()).startFailures).toHaveLength(1);
  const pending = await store.get(id);
  const expiresAt = pending?.metadata?.claim?.expiresAt;
  if (!expiresAt) {
    throw new Error("Missing original lease expiry.");
  }
  const deadline = expiresAt + 5 * 60 * 1000;
  await store.dispatch({ cardId: id, now: deadline });
  await expect(store.get(id)).resolves.toEqual(pending);
  await store.dispatch({ cardId: id, now: deadline + 1 });
  const expired = await store.get(id);
  expect(expired?.status).toBe("blocked");
  expect(expired?.metadata?.claim).toBeUndefined();
  await expect(dispatch()).rejects.toThrow("already reserved");
  expect(run).toHaveBeenCalledOnce();
});

it("does not clean up a managed workspace after an uncertain admission", async () => {
  const store = createWorkboardSqliteTestStore();
  const card = await store.create({
    title: "Worker with managed files",
    status: "ready",
    workspace: { kind: "worktree", path: "/repo", branch: "main" },
    workspaceAccess: { unrestricted: true },
  });
  const worktrees = {
    resolveCheckoutRoot: vi.fn().mockResolvedValue(undefined),
    create: vi.fn().mockResolvedValue({
      id: "managed-id",
      path: "/state/worktrees/fingerprint/wb-card",
      branch: `openclaw/wb-${card.id}`,
    }),
    release: vi.fn(),
    removeIfLossless: vi.fn().mockResolvedValue(true),
  };
  const run = vi.fn().mockRejectedValueOnce(new Error("Reply lost"));
  const result = await dispatchAndStartWorkboardCards({
    store,
    subagent: { run },
    worktrees,
    options: { cardId: card.id, targetMode: "dispatch", intentRunId, materializeWorktree: true },
  });
  expect(result.startFailures).toHaveLength(1);
  expect(run).toHaveBeenCalledOnce();
  expect(worktrees.create).toHaveBeenCalledOnce();
  expect(worktrees.release).not.toHaveBeenCalled();
  expect(worktrees.removeIfLossless).not.toHaveBeenCalled();
  const saved = await store.get(card.id);
  expect(saved?.status).toBe("running");
  expect(saved?.metadata?.claim).toBeDefined();
  expect(saved?.metadata?.automation?.workspace?.path).toBe("/state/worktrees/fingerprint/wb-card");
});

it("keeps the exact worker without an intent when the admission reply is lost", async () => {
  const { store, id, run } = await fixture();
  run.mockRejectedValueOnce(new Error("Admission reply lost"));
  const dispatch = () =>
    dispatchAndStartWorkboardCards({
      store,
      subagent: { run },
      options: { cardId: id, targetMode: "dispatch" },
    });
  expect((await dispatch()).startFailures).toHaveLength(1);
  const pending = await store.get(id);
  const launch = pending?.metadata?.automation?.launch;
  const claim = pending?.metadata?.claim;
  if (launch?.phase !== "prepared" || !claim) {
    throw new Error("Expected the original prepared worker and claim.");
  }
  expect(pending?.status).toBe("running");
  expect(pending?.metadata?.automation?.reservedIntentDigests).toBeUndefined();
  expect(
    await store.failPreparedLaunch(id, {
      expectedLaunch: launch,
      admissionUnknown: true,
      failedAt: Date.now(),
      reason: "No session visible after restart",
    }),
  ).toBe(false);
  expect((await dispatch()).started).toHaveLength(0);
  expect(run).toHaveBeenCalledOnce();
  await expect(store.get(id)).resolves.toEqual(pending);
  const progress = await store.heartbeat(id, {
    ownerId: claim.ownerId,
    token: claim.token,
    runId: launch.provisionalRunId,
  });
  const end = (runId: string) =>
    syncWorkboardSubagentEnded({
      store,
      event: {
        targetSessionKey: launch.requestedSessionKey,
        runId,
        endedAt: progress.updatedAt + 1,
        outcome: "ok",
      },
    });
  expect(await end("unrelated")).toBe(0);
  await expect(store.get(id)).resolves.toEqual(progress);
  expect(await end(launch.provisionalRunId)).toBe(1);
  const settled = await store.get(id);
  expect(settled?.status).toBe("review");
  expect(settled?.metadata?.claim).toBeUndefined();
});
