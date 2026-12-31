import { Command } from "commander";
import { assert, beforeEach, describe, expect, it, vi } from "vitest";
import { registerWorkboardCli } from "./cli.js";
import type { WorkboardStore } from "./store.js";
import { createWorkboardSqliteTestStore } from "./test/sqlite-store.js";

const gatewayRuntime = vi.hoisted(() => ({
  callGatewayFromCli: vi.fn(),
  ownerRoute: vi.fn(),
  isImplicitLocalGatewayTargetFromCli: vi.fn(async () => false),
}));

vi.mock(import("openclaw/plugin-sdk/gateway-runtime"), async (importOriginal) => ({
  ...(await importOriginal()),
  ...gatewayRuntime,
}));

vi.mock("openclaw/plugin-sdk/cli-state-owner", async (importOriginal) => ({
  ...(await importOriginal<typeof import("openclaw/plugin-sdk/cli-state-owner")>()),
  runWithLocalStateOwner: (request: { runLocal: (scope: { assertCurrent(): void }) => unknown }) =>
    gatewayRuntime.ownerRoute(request) ?? request.runLocal({ assertCurrent() {} }),
}));

async function captureStdout(run: () => Promise<unknown>): Promise<string> {
  let output = "";
  using _ = vi.spyOn(process.stdout, "write").mockImplementation((chunk): boolean => {
    output += String(chunk);
    return true;
  });
  await run();
  return output;
}

describe("registerWorkboardCli", () => {
  let store: WorkboardStore;
  let program: Command;
  const parse = (...args: string[]) => program.parseAsync(["workboard", ...args], { from: "user" });
  const captureCli = (...args: string[]) => captureStdout(() => parse(...args));

  beforeEach(() => {
    store = createWorkboardSqliteTestStore();
    program = new Command().exitOverride().configureOutput({ writeErr() {}, writeOut() {} });
    registerWorkboardCli({ program, withStore: async (action) => action(store) });
    gatewayRuntime.callGatewayFromCli.mockReset();
    gatewayRuntime.ownerRoute.mockReset();
    gatewayRuntime.isImplicitLocalGatewayTargetFromCli.mockReset().mockResolvedValue(false);
    delete process.env.OPENCLAW_GATEWAY_URL;
  });

  it("rejects invalid list status filters instead of reporting an empty board", async () => {
    const running = await store.create({ title: "Active work", status: "running" });
    await store.create({ title: "Queued work", status: "todo" });
    const output = await captureCli("list", "--status", "running", "--json");
    expect(JSON.parse(output)).toMatchObject({ cards: [{ id: running.id }] });
    await captureStdout(() =>
      expect(parse("list", "--status", "runnning", "--json")).rejects.toThrow(
        /Allowed choices are.*running/,
      ),
    );
  });

  it("follows list cursors before applying the status filter", async () => {
    const first = await store.create({ title: "First page", status: "todo" });
    const match = await store.create({ title: "Second page", status: "ready" });
    const { boards, revision, statuses } = await store.listCards("default");
    const page = { boards, revision, statuses };
    const nextCursor = { position: first.position, createdAt: first.createdAt, id: first.id };
    using listCards = vi
      .spyOn(store, "listCards")
      .mockResolvedValueOnce({ ...page, cards: [first], nextCursor })
      .mockResolvedValueOnce({ ...page, cards: [match] });

    const output = await captureCli("list", "--board", "default", "--status", "ready", "--json");
    expect(listCards.mock.calls).toEqual([
      ["default", undefined, undefined],
      ["default", undefined, nextCursor],
    ]);
    expect(JSON.parse(output)).toEqual({ cards: [expect.objectContaining({ id: match.id })] });
  });

  function createProgram(target: WorkboardStore) {
    const command = new Command().exitOverride().configureOutput({ writeErr() {}, writeOut() {} });
    registerWorkboardCli({ program: command, withStore: async (action) => action(target) });
    return command;
  }

  it("routes an implicit exact request through the owner-bound Gateway", async () => {
    gatewayRuntime.isImplicitLocalGatewayTargetFromCli.mockResolvedValue(true);
    gatewayRuntime.ownerRoute.mockResolvedValueOnce({ started: [], startFailures: [] });
    const intentRunId = `wb-${"b".repeat(40)}`;
    await captureCli("dispatch", "--card", "target", "--intent-run-id", intentRunId);
    expect(gatewayRuntime.ownerRoute).toHaveBeenCalledWith(
      expect.objectContaining({
        method: "workboard.cards.dispatchExact.owner",
        params: expect.objectContaining({ cardId: "target", intentRunId }),
        scopes: ["operator.write", "operator.read"],
      }),
    );
    expect(gatewayRuntime.callGatewayFromCli).not.toHaveBeenCalled();
  });

  it("refuses exact dispatch when the local Gateway is offline", async () => {
    gatewayRuntime.isImplicitLocalGatewayTargetFromCli.mockResolvedValue(true);
    using dispatch = vi.spyOn(store, "dispatch");
    await expect(parse("dispatch", "--card", "target")).rejects.toThrow(
      "Exact dispatch requires a running Gateway",
    );
    expect(dispatch).not.toHaveBeenCalled();
    expect(gatewayRuntime.callGatewayFromCli).not.toHaveBeenCalled();
  });

  it("forwards an exact card and optional intent through the scoped Gateway method", async () => {
    const intentRunId = `wb-${"a".repeat(40)}`;
    gatewayRuntime.callGatewayFromCli.mockResolvedValue({ started: [], startFailures: [] });
    for (const intent of [undefined, intentRunId]) {
      const command = createProgram(store);
      await captureStdout(async () => {
        await command.parseAsync(
          [
            "workboard",
            "dispatch",
            "--board",
            "ops",
            "--card",
            "card-exact-1",
            ...(intent ? ["--intent-run-id", intent, "--max-starts", "1"] : []),
          ],
          { from: "user" },
        );
      });
      expect(gatewayRuntime.callGatewayFromCli).toHaveBeenLastCalledWith(
        "workboard.cards.dispatchExact",
        expect.anything(),
        {
          boardId: "ops",
          cardId: "card-exact-1",
          ...(intent ? { intentRunId: intent, maxStarts: 1 } : {}),
        },
        { mode: "cli", scopes: ["operator.write", "operator.read"] },
      );
    }
  });

  it("rejects invalid exact-card options before contacting the Gateway", async () => {
    const cases: Array<[string[], string]> = [
      [["--card", "   "], "--card must be a non-empty string."],
      [["--intent-run-id", `wb-${"a".repeat(40)}`], "--intent-run-id requires --card."],
      ...["bad", `wb-${"A".repeat(40)}`, `wb-${"a".repeat(39)}`, `wb-${"a".repeat(40)}\n`].map(
        (intent): [string[], string] => [
          ["--card", "card-exact-1", "--intent-run-id", intent],
          "--intent-run-id must be a wb-<40 lowercase hex> dispatch intent id.",
        ],
      ),
      [
        ["--card", "card-exact-1", "--max-starts", "2"],
        "--max-starts must be 1 when --card is provided.",
      ],
    ];
    for (const [args, message] of cases) {
      await expect(
        createProgram(store).parseAsync(["workboard", "dispatch", ...args], { from: "user" }),
      ).rejects.toThrow(message);
    }
    expect(gatewayRuntime.callGatewayFromCli).not.toHaveBeenCalled();
  });

  it("never falls back to local data-only dispatch for an exact card", async () => {
    const card = await store.create({ title: "Exact Gateway target", status: "ready" });
    using dispatch = vi.spyOn(store, "dispatch");
    for (const message of [
      "connect ECONNREFUSED 127.0.0.1:18789",
      "unknown method: workboard.cards.dispatch",
      "unknown method: workboard.cards.dispatchWithOptions",
      "unknown method: workboard.cards.dispatchExact",
    ]) {
      gatewayRuntime.callGatewayFromCli.mockRejectedValueOnce(new Error(message));
      await expect(
        createProgram(store).parseAsync(["workboard", "dispatch", "--card", card.id], {
          from: "user",
        }),
      ).rejects.toThrow(message);
      await expect(store.get(card.id)).resolves.toEqual(card);
    }
    expect(dispatch).not.toHaveBeenCalled();
  });

  it("requests minimum scopes unless full-host access is explicit", async () => {
    gatewayRuntime.callGatewayFromCli.mockResolvedValue({ started: [], startFailures: [] });
    for (const admin of [false, true]) {
      await parse("dispatch", ...(admin ? ["--admin"] : []));
      const [method, , input, options] = gatewayRuntime.callGatewayFromCli.mock.lastCall!;
      expect(method).toBe("workboard.cards.dispatch");
      expect(input).not.toHaveProperty("maxStarts");
      expect(options).toEqual({
        mode: "cli",
        scopes: [...(admin ? ["operator.admin"] : []), "operator.write", "operator.read"],
      });
    }
  });

  it.each([false, true])("reports each dispatch failure with JSON=%s", async (json) => {
    const result = {
      started: [{ cardId: "started-card", runId: "run-started" }],
      startFailures: [
        { cardId: "12345678-first", error: "offline" },
        { cardId: "abcdef01-second", error: "missing" },
      ],
    };
    gatewayRuntime.callGatewayFromCli.mockResolvedValueOnce(result);
    const output = await captureCli("dispatch", ...(json ? ["--json"] : []));

    if (json) {
      expect(JSON.parse(output)).toEqual(result);
    } else {
      expect(output).toBe(
        "dispatch complete: started=1 failures=2\n12345678: offline\nabcdef01: missing\n",
      );
    }
  });

  it("does not fall back when an older gateway lacks max-starts dispatch", async () => {
    const card = await store.create({ title: "Bounded dispatch", status: "ready" });
    const method = "workboard.cards.dispatchWithOptions";
    gatewayRuntime.callGatewayFromCli.mockRejectedValueOnce(new Error(`unknown method: ${method}`));
    await expect(parse("dispatch", "--max-starts", "1")).rejects.toThrow(
      `unknown method: ${method}`,
    );
    const [calledMethod, , input] = gatewayRuntime.callGatewayFromCli.mock.calls[0]!;
    expect(calledMethod).toBe(method);
    expect(input).toMatchObject({ maxStarts: 1 });
    await expect(store.get(card.id)).resolves.toMatchObject({ status: "ready" });
  });

  it("rejects invalid --max-starts value", async () => {
    await expect(parse("dispatch", "--max-starts", "1e3")).rejects.toThrow(
      "--max-starts must be a positive integer.",
    );
    expect(gatewayRuntime.callGatewayFromCli).not.toHaveBeenCalled();
  });

  it("renders a claimed card through operator move and archival without leaking its token", async () => {
    await captureCli("create", "Claimed card");
    const [card] = await store.list();
    assert(card);
    expect(card.metadata?.automation?.workspaceAccess).toEqual({ unrestricted: true });
    const id = card.id;
    await store.claim(id, { ownerId: "worker", token: "secret-token" });
    for (const args of [["list"], ["show", id]]) {
      const output = await captureCli(...args, "--json");
      expect(output).not.toContain("secret-token");
      expect(output).toContain("[redacted]");
    }
    const output = await captureCli("move", id.slice(0, 8), "--status", "review", "--json");
    const parsed = JSON.parse(output);
    expect(parsed).toMatchObject({ card: { id, status: "review" } });
    expect(parsed.card.metadata.claim.token).toBe("[redacted]");
    expect(output).not.toContain("secret-token");
    await store.archive(id, true);
    await store.create({ title: "Active card" });
    const defaultOutput = await captureCli("list");
    const includeOutput = await captureCli("list", "--include-archived");
    expect(defaultOutput).toContain("Active card");
    expect(defaultOutput).not.toContain("Claimed card");
    expect(includeOutput).toContain("Active card");
    expect(includeOutput).toContain("Claimed card");
    expect(includeOutput).toContain("(archived)");
    const jsonOutput = await captureCli("list", "--json");
    expect(jsonOutput).toContain(id);
    expect(jsonOutput).toContain("archivedAt");
    expect(await captureCli("show", id)).toContain("Claimed card (archived)");
  });
});
