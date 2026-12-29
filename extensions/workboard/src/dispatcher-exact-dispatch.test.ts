import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { dispatchAndStartWorkboardCards } from "./dispatcher.js";
import { createWorkboardSqliteTestStore } from "./test/sqlite-store.js";

type DispatchOptions = NonNullable<Parameters<typeof dispatchAndStartWorkboardCards>[0]["options"]>;

const intentRunId = `wb-${"a".repeat(40)}`;

describe("exact-card dispatch", () => {
  it("checks board membership again after the exact dispatch transaction", async () => {
    const store = createWorkboardSqliteTestStore();
    const card = await store.create({
      title: "Moving",
      boardId: "ops",
      status: "ready",
      workspaceAccess: { unrestricted: true },
    });
    using dispatch = vi.spyOn(store, "dispatch").mockResolvedValueOnce({
      promoted: [],
      reclaimed: [],
      blocked: [],
      orchestrated: [],
      count: 0,
    });
    using get = vi.spyOn(store, "get").mockResolvedValueOnce({
      ...card,
      metadata: {
        ...card.metadata,
        automation: { ...card.metadata?.automation, boardId: "other" },
      },
    });
    using claim = vi.spyOn(store, "claim");
    const run = vi.fn();
    await expect(
      dispatchAndStartWorkboardCards({
        store,
        subagent: { run },
        options: { cardId: card.id, boardId: "ops", targetMode: "dispatch" },
      }),
    ).rejects.toThrow("no longer on the requested board");
    expect(dispatch).toHaveBeenCalledOnce();
    expect(get).toHaveBeenCalledWith(card.id);
    expect(claim).not.toHaveBeenCalled();
    expect(run).not.toHaveBeenCalled();
  });

  it.each(["release", "replace"] as const)(
    "does not launch or block after a same-owner claim change during context lookup (%s)",
    async (event) => {
      const store = createWorkboardSqliteTestStore();
      const target = await store.create({
        title: "Replaced",
        status: "ready",
        workspaceAccess: { unrestricted: true },
      });
      const run = vi.fn();
      let replacement: Awaited<ReturnType<typeof store.get>>;
      using context = vi.spyOn(store, "buildWorkerContext").mockImplementationOnce(async (id) => {
        const current = await store.get(id);
        const claim = current?.metadata?.claim;
        if (!claim) {
          throw new Error("Expected a claim before building context.");
        }
        await store.releaseClaim(id, { ownerId: claim.ownerId, token: claim.token });
        if (event === "replace") {
          await store.claim(id, { ownerId: claim.ownerId });
        }
        replacement = await store.get(id);
        return "Earlier context";
      });
      const result = await dispatchAndStartWorkboardCards({
        store,
        subagent: { run },
        options: { cardId: target.id, targetMode: "dispatch", intentRunId },
      });
      expect(context).toHaveBeenCalledWith(target.id);
      expect(replacement).toBeDefined();
      expect(result.started).toHaveLength(0);
      expect(result.startFailures).toHaveLength(1);
      expect(run).not.toHaveBeenCalled();
      await expect(store.get(target.id)).resolves.toEqual(replacement);
    },
  );

  it.each(["accept", "fail"] as const)(
    "leaves a moved card unchanged on late %s",
    async (outcome) => {
      const store = createWorkboardSqliteTestStore();
      const target = await store.create({
        title: "Pending",
        status: "ready",
        boardId: "ops",
        workspaceAccess: { unrestricted: true },
      });
      let moved: Awaited<ReturnType<typeof store.get>>;
      const run = vi.fn(async () => {
        moved = await store.update(target.id, { boardId: "other" });
        if (outcome === "fail") {
          throw new Error("Worker declined");
        }
        return { runId: "accepted-run" };
      });
      const result = await dispatchAndStartWorkboardCards({
        store,
        subagent: { run },
        options: { boardId: "ops", cardId: target.id, targetMode: "dispatch", intentRunId },
      });
      expect(run).toHaveBeenCalledOnce();
      expect(result.started).toHaveLength(outcome === "accept" ? 1 : 0);
      expect(result.startFailures).toHaveLength(outcome === "fail" ? 1 : 0);
      expect(moved).toBeDefined();
      await expect(store.get(target.id)).resolves.toEqual(moved);
    },
  );

  it.each(["current", "reply", "log"] as const)(
    "keeps an accepted worker and fences optional logging when requester authority changes (%s)",
    async (when) => {
      let current = true;
      const store = createWorkboardSqliteTestStore({
        beforeCardWrite: (_id, { card }) => {
          if (when === "log" && card.metadata?.workerLogs?.length) {
            current = false;
          }
        },
      });
      const target = await store.create({
        title: "Bound worker receipt",
        status: "ready",
        workspaceAccess: { unrestricted: true },
      });
      const runId = "accepted-worker-alias";
      const run = vi.fn(async () => {
        current = when !== "reply";
        return { runId };
      });
      const result = await dispatchAndStartWorkboardCards({
        store,
        subagent: { run },
        options: {
          cardId: target.id,
          targetMode: "dispatch",
          intentRunId,
          assertOwnerCurrent: () => {
            if (!current) {
              throw new Error("Requester retired");
            }
          },
        },
      });
      expect(run).toHaveBeenCalledOnce();
      expect(result.startFailures).toEqual([]);
      expect(result.started).toMatchObject([{ runId }]);
      const saved = await store.get(target.id);
      expect(saved?.status).toBe("running");
      expect(saved?.metadata?.claim).toBeDefined();
      expect(saved?.metadata?.automation?.launch).toMatchObject({
        phase: "accepted",
        acceptedRunId: runId,
      });
      expect(saved?.metadata?.workerLogs ?? []).toHaveLength(when === "current" ? 1 : 0);
    },
  );

  it("starts only the selected ready card and binds the run to its intent", async () => {
    const store = createWorkboardSqliteTestStore();
    const neighbor = await store.create({
      title: "Urgent neighboring card",
      status: "ready",
      priority: "urgent",
      workspaceAccess: { unrestricted: true },
    });
    const target = await store.create({
      title: "Exact low-priority card",
      status: "ready",
      priority: "low",
      workspaceAccess: { unrestricted: true },
    });
    const beforeNeighbor = await store.get(neighbor.id);
    using allBoards = vi
      .spyOn(store, "listBoards")
      .mockRejectedValue(new Error("unexpected board scan"));
    const list = vi.spyOn(store, "list").mockRejectedValue(new Error("unexpected queue scan"));
    const run = vi.fn().mockResolvedValue({ runId: "accepted-target-run" });

    const result = await dispatchAndStartWorkboardCards({
      store,
      subagent: { run },
      options: { cardId: target.id, targetMode: "dispatch", intentRunId, maxStarts: 1 },
    });

    expect(result.started).toEqual([
      expect.objectContaining({ cardId: target.id, runId: "accepted-target-run" }),
    ]);
    expect(result.startFailures).toEqual([]);
    const expectedRunId = `workboard:intent:${createHash("sha256")
      .update(target.id)
      .update("\0")
      .update(intentRunId)
      .digest("hex")}`;
    expect(run).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ idempotencyKey: expectedRunId }),
    );
    expect(allBoards).not.toHaveBeenCalled();
    expect(list).not.toHaveBeenCalled();
    await expect(store.get(neighbor.id)).resolves.toEqual(beforeNeighbor);
    await expect(store.get(target.id)).resolves.toMatchObject({
      metadata: { automation: { launch: { phase: "accepted", provisionalRunId: expectedRunId } } },
    });
  });

  it.each(["backlog", "todo", "blocked", "review", "done"] as const)(
    "does not turn exact dispatch into a manual start from %s",
    async (status) => {
      const store = createWorkboardSqliteTestStore();
      const target = await store.create({
        title: `Exact ${status}`,
        status,
        workspaceAccess: { unrestricted: true },
      });
      const before = await store.get(target.id);
      const run = vi.fn();

      const result = await dispatchAndStartWorkboardCards({
        store,
        subagent: { run },
        options: { cardId: target.id, targetMode: "dispatch", maxStarts: 1 },
      });

      expect(result.started).toEqual([]);
      expect(result.startFailures).toEqual([
        expect.objectContaining({ cardId: target.id, error: expect.stringContaining(status) }),
      ]);
      expect(run).not.toHaveBeenCalled();
      await expect(store.get(target.id)).resolves.toEqual(before);
    },
  );

  it.each([
    { label: "due", offset: -1_000, starts: true },
    { label: "future", offset: 60_000, starts: false },
  ])("honors the $label target's schedule without dispatching its neighbor", async (scenario) => {
    const store = createWorkboardSqliteTestStore();
    const now = Date.now();
    const target = await store.create({
      title: "Scheduled exact target",
      status: "scheduled",
      scheduledAt: now + scenario.offset,
      workspaceAccess: { unrestricted: true },
    });
    const neighbor = await store.create({
      title: "Due neighboring card",
      status: "scheduled",
      scheduledAt: now - 1_000,
    });
    const beforeNeighbor = await store.get(neighbor.id);
    const run = vi.fn().mockResolvedValue({ runId: "scheduled-target-run" });

    const result = await dispatchAndStartWorkboardCards({
      store,
      subagent: { run },
      options: { cardId: target.id, targetMode: "dispatch", maxStarts: 1, now },
    });

    expect(run).toHaveBeenCalledTimes(scenario.starts ? 1 : 0);
    expect(result.started).toHaveLength(scenario.starts ? 1 : 0);
    expect(result.startFailures).toHaveLength(scenario.starts ? 0 : 1);
    await expect(store.get(neighbor.id)).resolves.toEqual(beforeNeighbor);
  });

  it("retains the manual start behavior for an explicit start target", async () => {
    const store = createWorkboardSqliteTestStore();
    const target = await store.create({
      title: "Manual start target",
      status: "todo",
      workspaceAccess: { unrestricted: true },
    });
    const run = vi.fn().mockResolvedValue({ runId: "manual-start-run" });

    const result = await dispatchAndStartWorkboardCards({
      store,
      subagent: { run },
      options: { cardId: target.id, targetMode: "start", maxStarts: 1 },
    });

    expect(result.started).toEqual([expect.objectContaining({ cardId: target.id })]);
    expect(result.startFailures).toEqual([]);
  });

  it("keeps atomic owner capacity across boards without reading the queue", async () => {
    const store = createWorkboardSqliteTestStore();
    const active = await store.create({
      title: "Active owner",
      status: "ready",
      boardId: "ops",
      agentId: "shared-owner",
    });
    await store.claim(active.id, { ownerId: "shared-owner" });
    const target = await store.create({
      title: "Blocked exact target",
      status: "ready",
      boardId: "product",
      agentId: "shared-owner",
      workspaceAccess: { unrestricted: true },
    });
    using allBoards = vi
      .spyOn(store, "listBoards")
      .mockRejectedValue(new Error("unexpected board scan"));
    const list = vi.spyOn(store, "list").mockRejectedValue(new Error("unexpected queue scan"));
    const run = vi.fn();

    const result = await dispatchAndStartWorkboardCards({
      store,
      subagent: { run },
      options: { cardId: target.id, targetMode: "dispatch", maxStarts: 1 },
    });

    expect(result.startFailures).toEqual([
      expect.objectContaining({
        cardId: target.id,
        error: expect.stringContaining("shared-owner"),
      }),
    ]);
    expect(run).not.toHaveBeenCalled();
    expect(allBoards).not.toHaveBeenCalled();
    expect(list).not.toHaveBeenCalled();
    await expect(store.get(target.id)).resolves.toMatchObject({ status: "ready" });
  });

  it.each([
    { name: "no card", options: { intentRunId } },
    { name: "manual start", options: { targetMode: "start", intentRunId } },
    { name: "malformed intent", options: { targetMode: "dispatch", intentRunId: "invalid" } },
    {
      name: "uppercase intent",
      options: { targetMode: "dispatch", intentRunId: `wb-${"A".repeat(40)}` },
    },
    {
      name: "trailing newline",
      options: { targetMode: "dispatch", intentRunId: `${intentRunId}\n` },
    },
    { name: "multiple starts", options: { targetMode: "dispatch", maxStarts: 2 } },
  ] satisfies Array<{ name: string; options: DispatchOptions }>)(
    "rejects $name before changing a card or launching work",
    async (scenario) => {
      const store = createWorkboardSqliteTestStore();
      const target = await store.create({ title: "Unchanged exact target", status: "ready" });
      const before = await store.get(target.id);
      const run = vi.fn();

      await expect(
        dispatchAndStartWorkboardCards({
          store,
          subagent: { run },
          options: {
            ...(scenario.name === "no card" ? {} : { cardId: target.id }),
            ...scenario.options,
          },
        }),
      ).rejects.toThrow();

      expect(run).not.toHaveBeenCalled();
      await expect(store.get(target.id)).resolves.toEqual(before);
    },
  );
});

it.each(["write", "reply"] as const)(
  "fences the materialized workspace without removing an admitted worker (%s)",
  async (stage) => {
    let current = true;
    let attempted = 0;
    const managed = "/state/worktrees/fingerprint/wb-card";
    const store = createWorkboardSqliteTestStore({
      beforeCardWrite: (_id, { card }) => {
        if (!attempted && card.metadata?.automation?.workspace?.path === managed) {
          attempted += 1;
          if (stage === "write") {
            current = false;
          }
        }
      },
    });
    const card = await store.create({
      title: "Managed worker",
      status: "ready",
      workspace: { kind: "worktree", path: "/repo", branch: "main" },
      workspaceAccess: { unrestricted: true },
    });
    const worktrees = {
      resolveCheckoutRoot: vi.fn().mockResolvedValue(undefined),
      create: vi.fn().mockResolvedValue({
        id: "managed-id",
        path: managed,
        branch: `openclaw/wb-${card.id}`,
      }),
      release: vi.fn(),
      removeIfLossless: vi.fn().mockResolvedValue(true),
    };
    const run = vi.fn(async () => {
      current = false;
      return { runId: "accepted-run" };
    });
    const result = await dispatchAndStartWorkboardCards({
      store,
      subagent: { run },
      worktrees,
      options: {
        cardId: card.id,
        targetMode: "dispatch",
        intentRunId,
        materializeWorktree: true,
        assertOwnerCurrent: () => {
          if (!current) {
            throw new Error("Requester retired");
          }
        },
      },
    });
    expect(worktrees.create).toHaveBeenCalledOnce();
    expect(attempted).toBe(1);
    expect(current).toBe(false);
    expect(worktrees.removeIfLossless).not.toHaveBeenCalled();
    expect(worktrees.release).not.toHaveBeenCalled();
    const saved = await store.get(card.id);
    expect(saved?.status).toBe("running");
    expect(saved?.metadata?.claim).toBeDefined();
    if (stage === "write") {
      expect(run).not.toHaveBeenCalled();
      expect(result.startFailures).toHaveLength(1);
      expect(result.started).toHaveLength(0);
      expect(saved?.metadata?.automation?.workspace).toEqual(card.metadata?.automation?.workspace);
      expect(saved?.metadata?.automation?.launch).toBeUndefined();
    } else {
      expect(run).toHaveBeenCalledOnce();
      expect(result.startFailures).toHaveLength(0);
      expect(result.started).toHaveLength(1);
      expect(saved?.metadata?.automation?.workspace?.path).toBe(managed);
      expect(saved?.metadata?.automation?.launch?.phase).toBe("accepted");
    }
  },
);
