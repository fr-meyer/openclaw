import { expect, it, vi } from "vitest";
import type { WorkboardMutationScope } from "./store-inputs.js";
import { createKernelStores } from "./test/sqlite-kernel.js";
import { createWorkboardSqliteTestHarness } from "./test/sqlite-store.js";

function fixture() {
  return createWorkboardSqliteTestHarness({ createStores: createKernelStores });
}

it.each([
  { boardId: "other" },
  { agentId: "other" },
  { workspace: { kind: "dir", path: "/other" } },
  { workspaceAccess: { unrestricted: true } },
])("checks placement before promoting a due claim target %#", async (change) => {
  using clock = vi.spyOn(Date, "now").mockReturnValue(10_000);
  const { store, stores } = fixture();
  const card = await store.create({
    title: "Selected",
    status: "ready",
    boardId: "ops",
    agentId: "worker",
  });
  const moved = await store.update(card.id, {
    ...change,
    status: "scheduled",
    scheduledAt: 10_001,
  });
  clock.mockReturnValue(10_002);
  using promote = vi.spyOn(stores.cards, "registerIfUpdatedAt");
  using claim = vi.spyOn(stores.cards, "claimIfOwnerAvailable");

  await expect(
    store.claim(
      card.id,
      { ownerId: "worker" },
      {
        expectedAuthority: { boardId: "ops", status: card.status, agentId: card.agentId },
      },
    ),
  ).rejects.toThrow("workspace or placement changed");
  expect(promote).not.toHaveBeenCalled();
  expect(claim).not.toHaveBeenCalled();
  await expect(store.get(card.id)).resolves.toEqual(moved);
});

it("rejects a prior same-owner dispatch before its first preparation, even with token reuse", async () => {
  using clock = vi.spyOn(Date, "now");
  clock.mockReturnValue(10_000);
  const { store } = fixture();
  const card = await store.create({ title: "Unprepared", status: "ready" });
  const actor = { ownerId: "worker", token: "reused-token" };
  const first = await store.claim(card.id, actor);
  const scope = {
    ...actor,
    expectedBoardId: "default",
    expectedClaimGeneration: first.card.metadata?.claim?.claimedAt,
  };
  await store.releaseClaim(card.id, actor);
  const second = await store.claim(card.id, actor);
  expect(Date.now()).toBe(10_000);
  expect(second.card.metadata?.claim?.claimedAt).toBeGreaterThan(scope.expectedClaimGeneration!);
  const prepare = (authorization: WorkboardMutationScope) =>
    store.prepareExecutionLaunch(card.id, {
      requestedSessionKey: "worker-session",
      scope: authorization,
      now: 10_000,
    });

  await expect(prepare(scope)).rejects.toThrow("dispatch claim changed or expired");
  await expect(store.block(card.id, { reason: "late failure" }, scope)).rejects.toThrow(
    "dispatch claim changed or expired",
  );
  await expect(store.addWorkerLog(card.id, { message: "late log" }, scope)).rejects.toThrow(
    "dispatch claim changed or expired",
  );
  await expect(store.get(card.id)).resolves.toEqual(second.card);
  const generation = second.card.metadata?.claim?.claimedAt;
  const current = await prepare({ ...scope, expectedClaimGeneration: generation });
  expect(current.launch.claimGeneration).toBe(generation);
});

it.each([
  "released",
  "expired",
  "owner",
  "token",
  "board",
  "status",
  "archived",
  "missing generation",
  "missing board",
])("refuses an invalid dispatch scope before preparation (%s)", async (scenario) => {
  using clock = vi.spyOn(Date, "now").mockReturnValue(10_000);
  const { store } = fixture();
  const card = await store.create({ title: "Owned", status: "ready" });
  const actor = { ownerId: "worker", token: "worker-token" };
  const claimed = await store.claim(card.id, { ...actor, ttlSeconds: 1 });
  const scope: WorkboardMutationScope = {
    ...actor,
    expectedBoardId: "default",
    expectedClaimGeneration: claimed.card.metadata?.claim?.claimedAt,
  };
  switch (scenario) {
    case "released":
      await store.releaseClaim(card.id, actor);
      break;
    case "expired":
      clock.mockReturnValue(11_000);
      break;
    case "owner":
      scope.ownerId = "other";
      break;
    case "token":
      scope.token = "other";
      break;
    case "board":
      scope.expectedBoardId = "other";
      break;
    case "status":
      await store.update(card.id, { status: "review" });
      break;
    case "archived":
      await store.archive(card.id, true);
      break;
    case "missing generation":
      delete scope.expectedClaimGeneration;
      break;
    case "missing board":
      delete scope.expectedBoardId;
      break;
  }
  const before = await store.get(card.id);
  await expect(
    store.prepareExecutionLaunch(card.id, {
      requestedSessionKey: "worker-session",
      scope,
      now: 10_000,
    }),
  ).rejects.toThrow("dispatch claim changed or expired");
  await expect(store.get(card.id)).resolves.toEqual(before);
});

it.each([{ agentId: "replacement" }, { workspace: { kind: "dir", path: "/replacement" } }])(
  "rejects a dispatch after a same-board context edit %#",
  async (change) => {
    const { store } = fixture();
    const card = await store.create({ title: "Selected", status: "ready", boardId: "ops" });
    const actor = { ownerId: "worker", token: "worker-token" };
    const claimed = await store.claim(card.id, actor);
    const scope = {
      ...actor,
      expectedBoardId: "ops",
      expectedClaimGeneration: claimed.card.metadata?.claim?.claimedAt,
      expectedClaimRevision: claimed.card.updatedAt,
    };
    const changed = await store.update(card.id, change);
    expect(changed.metadata?.claim).toEqual(claimed.card.metadata?.claim);
    await expect(
      store.prepareExecutionLaunch(card.id, {
        requestedSessionKey: "worker-session",
        scope,
        now: Date.now(),
      }),
    ).rejects.toThrow("dispatch claim changed or expired");
    await expect(store.block(card.id, { reason: "late failure" }, scope)).rejects.toThrow(
      "dispatch claim changed or expired",
    );
    await expect(store.addWorkerLog(card.id, { message: "late log" }, scope)).rejects.toThrow(
      "dispatch claim changed or expired",
    );
    await expect(store.get(card.id)).resolves.toEqual(changed);
  },
);

it.each(["moved", "edited", "wrong board", "stale revision", "expired", "current"] as const)(
  "checks the selected board and prepared revision on a late worker response (%s)",
  async (scenario) => {
    using clock = vi.spyOn(Date, "now").mockReturnValue(10_000);
    for (const response of ["accept", "fail"] as const) {
      clock.mockReturnValue(10_000);
      const { store } = fixture();
      const card = await store.create({
        title: "Pending response",
        status: "ready",
        boardId: "ops",
      });
      const actor = { ownerId: "worker", token: "worker-token" };
      const claimed = await store.claim(card.id, { ...actor, ttlSeconds: 1 });
      const { card: prepared, launch } = await store.prepareExecutionLaunch(card.id, {
        requestedSessionKey: "pending-worker",
        now: 10_000,
        scope: {
          ...actor,
          expectedBoardId: "ops",
          expectedClaimGeneration: claimed.card.metadata?.claim?.claimedAt,
          expectedClaimRevision: claimed.card.updatedAt,
        },
      });
      const guard = {
        expectedLaunch: launch,
        expectedBoardId: scenario === "wrong board" ? "other" : "ops",
        expectedClaimRevision:
          scenario === "stale revision" ? claimed.card.updatedAt : prepared.updatedAt,
      };
      if (scenario === "moved") {
        await store.update(card.id, { boardId: "other" });
      } else if (scenario === "edited") {
        await store.update(card.id, { agentId: "replacement" });
      } else if (scenario === "expired") {
        clock.mockReturnValue(11_000);
      }
      const before = await store.get(card.id);
      const current = scenario === "current";
      if (response === "accept") {
        const accepted = await store.acceptExecutionLaunch(card.id, {
          ...guard,
          expectedSessionKey: launch.requestedSessionKey,
          expectedRunId: launch.provisionalRunId,
          sessionKey: launch.requestedSessionKey,
          runId: "accepted-run",
          acceptedAt: launch.preparedAt + 1,
          execution: { ...prepared.execution!, runId: "accepted-run" },
        });
        expect(accepted?.metadata?.automation?.launch?.phase).toBe(
          current ? "accepted" : undefined,
        );
      } else {
        await expect(
          store.failPreparedLaunch(card.id, {
            ...guard,
            reason: "Late worker failure.",
            failedAt: launch.preparedAt + 1,
          }),
        ).resolves.toBe(current);
      }
      if (!current) {
        await expect(store.get(card.id)).resolves.toEqual(before);
      }
    }
  },
);

async function pendingWorker() {
  const { store } = fixture();
  const card = await store.create({ title: "Pending worker", status: "ready", boardId: "ops" });
  const actor = { ownerId: "worker", token: "worker-token" };
  const claimed = await store.claim(card.id, actor);
  const { card: prepared, launch } = await store.prepareExecutionLaunch(card.id, {
    requestedSessionKey: "pending-worker",
    now: Date.now(),
    scope: {
      ...actor,
      expectedBoardId: "ops",
      expectedClaimGeneration: claimed.card.metadata?.claim?.claimedAt,
      expectedClaimRevision: claimed.card.updatedAt,
    },
  });
  return { store, actor, prepared, launch };
}

it("retains a pending worker through authenticated heartbeats and a late launch failure", async () => {
  const { store, actor, prepared, launch } = await pendingWorker();
  const guard = {
    expectedLaunch: launch,
    expectedBoardId: "ops",
    expectedClaimRevision: prepared.updatedAt,
  };
  await expect(store.heartbeat(prepared.id, { ownerId: actor.ownerId })).rejects.toThrow(
    "requires the current claim token",
  );
  await store.heartbeat(prepared.id, actor);
  const refreshed = await store.heartbeat(prepared.id, actor);
  expect(refreshed.metadata?.automation?.launch).toMatchObject({
    preparedBoardId: "ops",
    preparedRevision: prepared.updatedAt,
    heartbeatRevision: refreshed.updatedAt,
  });

  await expect(
    store.failPreparedLaunch(prepared.id, {
      ...guard,
      reason: "Delayed response",
      failedAt: refreshed.updatedAt,
    }),
  ).resolves.toBe(false);
  await expect(store.get(prepared.id)).resolves.toEqual(refreshed);
  const accepted = await store.acceptExecutionLaunch(prepared.id, {
    ...guard,
    expectedSessionKey: launch.requestedSessionKey,
    expectedRunId: launch.provisionalRunId,
    sessionKey: launch.requestedSessionKey,
    runId: "accepted-run",
    acceptedAt: refreshed.updatedAt,
    execution: { ...prepared.execution!, runId: "accepted-run" },
  });
  expect(accepted?.metadata?.automation?.launch?.phase).toBe("accepted");
});

it("keeps recovery and a heartbeat from taking over a moved pending worker", async () => {
  const { store, actor, prepared, launch } = await pendingWorker();
  const moved = await store.update(prepared.id, { boardId: "other" });
  await expect(store.heartbeat(prepared.id, actor)).rejects.toThrow("card changed");
  await expect(
    store.failPreparedLaunch(prepared.id, {
      expectedLaunch: launch,
      reason: "Recovered after restart",
      failedAt: moved.updatedAt,
    }),
  ).resolves.toBe(false);
  await expect(
    store.syncLifecycle(prepared.id, {
      targetStatus: "review",
      executionStatus: "review",
      stale: undefined,
      now: moved.updatedAt,
      sourceUpdatedAt: moved.updatedAt,
      association: {
        expectedSessionKey: launch.requestedSessionKey,
        expectedRunId: launch.provisionalRunId,
        sessionKey: launch.requestedSessionKey,
        runId: "late-run",
        acceptedAt: moved.updatedAt,
      },
    }),
  ).resolves.toBe(false);
  await expect(store.get(prepared.id)).resolves.toEqual(moved);
});

it("refuses worker writes before an exact claim has a launch, preserving operator release", async () => {
  const { store } = fixture();
  const card = await store.create({ title: "Building context", status: "ready" });
  const ownerId = "worker";
  const { card: claimed, token } = await store.claim(card.id, { ownerId }, { exactDispatch: true });
  const prior = { worker: true as const, ownerId, runId: "prior-runtime" };
  await expect(store.releaseClaim(card.id, prior)).rejects.toThrow("current exact dispatch");
  await expect(store.complete(card.id, {}, prior)).rejects.toThrow("current exact dispatch");
  await expect(store.block(card.id, { reason: "Stale" }, prior)).rejects.toThrow(
    "current exact dispatch",
  );
  await expect(store.get(card.id)).resolves.toEqual(claimed);
  const released = await store.releaseClaim(card.id, { token });
  expect(released.metadata?.claim).toBeUndefined();
});

it("requires a bound run or the live token for workers on the same exact dispatch", async () => {
  const { store, actor, prepared, launch } = await pendingWorker();
  const { id } = prepared;
  const worker = { worker: true as const, ownerId: actor.ownerId };
  for (const scope of [
    worker,
    { ...worker, token: "old-token" },
    { ...worker, runId: "unrelated" },
    { ...worker, token: actor.token, runId: "unrelated" },
  ]) {
    await expect(store.releaseClaim(id, scope)).rejects.toThrow();
    await expect(store.addComment(id, { body: "Stale" }, scope)).rejects.toThrow();
    await expect(store.get(id)).resolves.toEqual(prepared);
  }
  const current = { ...worker, runId: launch.provisionalRunId, token: actor.token };
  await store.addComment(id, { body: "Worker progress" }, current);
  await store.addProof(id, { status: "passed", label: "Verified" }, current);
  const attached = await store.addAttachment(
    id,
    { fileName: "test.txt", contentBase64: "dGVzdA==" },
    current,
  );
  await store.deleteAttachment(id, attached.metadata!.attachments![0]!.id, current);
  await store.verify(id, { scope: "Progress", outcome: "confirmed" }, current);
  await store.addWorkerLog(id, { message: "Ready" }, current);
  const refreshed = await store.heartbeat(id, { ...worker, token: actor.token });
  expect(refreshed.metadata?.automation?.launch?.heartbeatRevision).toBe(refreshed.updatedAt);
  const accepted = await store.acceptExecutionLaunch(id, {
    expectedLaunch: launch,
    expectedBoardId: "ops",
    expectedClaimRevision: prepared.updatedAt,
    expectedSessionKey: launch.requestedSessionKey,
    expectedRunId: launch.provisionalRunId,
    sessionKey: launch.requestedSessionKey,
    runId: "current-runtime",
    acceptedAt: refreshed.updatedAt,
    execution: { ...prepared.execution!, runId: "current-runtime" },
  });
  expect(accepted?.runId).toBe("current-runtime");
  await expect(store.releaseClaim(id, current)).rejects.toThrow();
  await expect(store.get(id)).resolves.toEqual(accepted);
  const released = await store.releaseClaim(id, { ...worker, runId: "current-runtime" });
  expect(released.metadata?.claim).toBeUndefined();
});

it("does not carry a pending worker's progress across a concurrent operator edit", async () => {
  const { store, actor, prepared, launch } = await pendingWorker();
  const updated = await store.update(prepared.id, { title: "Operator edit" });
  await expect(
    store.addWorkerLog(
      prepared.id,
      { message: "Late progress" },
      { ...actor, worker: true, runId: launch.provisionalRunId },
    ),
  ).rejects.toThrow("current exact dispatch");
  await expect(store.get(prepared.id)).resolves.toEqual(updated);
});
