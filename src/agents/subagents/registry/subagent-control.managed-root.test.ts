import { expect, it, vi } from "vitest";
import { killSubagentRunAdmin } from "./subagent-control-kill.js";

const test = vi.hoisted(() => {
  const root = {
    runId: "review",
    taskRunId: "review",
    generation: 7,
    childSessionKey: "agent:main:subagent:review",
    requesterSessionKey: "agent:main:owner",
    execution: { status: "running" },
  };
  return { root, selected: vi.fn(), childRead: vi.fn(), cancel: vi.fn() };
});
vi.mock("./subagent-registry-memory.js", () => ({
  subagentRuns: new Map([[test.root.runId, test.root]]),
}));
vi.mock("./subagent-child-owner-match.js", () => ({
  resolveSubagentChildAuthority: () => ({ status: "matched" }),
}));
vi.mock("./subagent-registry-execution-cleanup.js", () => ({
  captureSubagentExecution: () => undefined,
}));
vi.mock("./subagent-registry-completion.js", () => ({
  resolveSubagentKillTargetState: () => undefined,
}));
vi.mock("./subagent-registry.js", () => ({
  withSubagentKillOwner: (_id: string, run: () => unknown) => run(),
}));
vi.mock("./subagent-control-kill-runtime.js", () => ({ mutateSubagentRunForKill: test.cancel }));
vi.mock("./subagent-control-kill-settlement.js", () => ({
  settleSubagentKillSources: async () => undefined,
}));
vi.mock("./subagent-control-kill-scope.js", () => ({
  withSubagentKillScope: (
    selection: { managedRootOnly?: boolean },
    run: (scope: unknown, trees: unknown[]) => unknown,
  ) => {
    test.selected(selection.managedRootOnly);
    const scope = {
      cancellationControl: { assertCurrent: () => {}, prepareRead: () => undefined },
      refresh: async () => 1,
    };
    const tree = {
      entry: test.root,
      session: {},
      isCurrent: () => true,
      canTraverse: () => true,
      prepareRead: () => undefined,
      errors: new Set(),
      get children() {
        test.childRead();
        return [];
      },
    };
    return run(scope, [tree]);
  },
}));
vi.mock("../../../auto-reply/reply/subagents-utils.js", () => ({}));
vi.mock("../../../config/sessions/transcript-lease.js", () => ({}));
vi.mock("../../../infra/agent-run-registry.js", () => ({}));
vi.mock("../../../sessions/chat-ref.js", () => ({}));
vi.mock("../../accepted-session-spawn.js", () => ({}));
vi.mock("../../tools/gateway-caller-context.js", () => ({}));
vi.mock("./subagent-control-commands.js", () => ({}));
vi.mock("./subagent-control-scope.js", () => ({}));
vi.mock("./subagent-control-session.js", () => ({}));
vi.mock("./subagent-run-generation.js", () => ({}));

const root = test.root;
const request = {
  cfg: {},
  sessionKey: root.childSessionKey,
  expectedRunId: root.runId,
  expectedGeneration: root.generation,
  expectedOwnerKey: root.requesterSessionKey,
  expectedTaskRunId: root.taskRunId,
};
const claim = {
  runId: root.runId,
  generation: root.generation,
  childSessionKey: root.childSessionKey,
  ownerKey: root.requesterSessionKey,
  taskId: root.taskRunId,
  flowId: "review-flow",
  controllerId: "publisher/v1",
  revision: 4,
};
it.each([false, true])(
  "keeps managed cancellation on its single root with claim result %s",
  async (killed) => {
    vi.clearAllMocks();
    test.cancel.mockResolvedValue({ killed, ...(killed ? {} : { error: "revision changed" }) });
    const result = await killSubagentRunAdmin(request, {
      managedFlowKill: claim,
      assertCurrent: () => {},
    });
    expect(result).toMatchObject({ found: true, killed, cascadeKilled: 0 });
    expect(test.selected).toHaveBeenCalledWith(true);
    expect(test.cancel).toHaveBeenCalledTimes(1);
    expect(test.cancel.mock.calls[0]?.[0]?.managedFlowKill).toEqual(claim);
    expect(test.childRead).toHaveBeenCalledTimes(0);
  },
);
it("rejects mismatched managed authority before opening a kill scope", async () => {
  vi.clearAllMocks();
  for (const change of [
    { runId: "other" },
    { taskId: "other" },
    { ownerKey: "other" },
    { childSessionKey: "other" },
    { generation: 8 },
  ]) {
    expect(
      await killSubagentRunAdmin(request, {
        managedFlowKill: { ...claim, ...change },
        assertCurrent: () => {},
      }),
    ).toEqual({ found: false, killed: false });
  }
  expect(test.selected).toHaveBeenCalledTimes(0);
  expect(test.cancel).toHaveBeenCalledTimes(0);
});
it("keeps ordinary admin traversal independent of managed flow grants", async () => {
  vi.clearAllMocks();
  test.cancel.mockResolvedValue({ killed: true });
  await killSubagentRunAdmin(request);
  expect(test.selected).toHaveBeenCalledWith(false);
  expect(test.childRead).toHaveBeenCalled();
});
