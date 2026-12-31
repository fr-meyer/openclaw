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
// mock-isolation: Only the synthetic root belongs in this registry. Do not share the process run map.
vi.mock("./subagent-registry-memory.js", () => ({
  subagentRuns: new Map([[test.root.runId, test.root]]),
}));
vi.mock("./subagent-child-owner-match.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./subagent-child-owner-match.js")>()),
  resolveSubagentChildAuthority: () => ({ status: "matched" }),
}));
// mock-isolation: Never capture live execution handles or abort processes for a fixture run.
vi.mock("./subagent-registry-execution-cleanup.js", () => ({
  captureSubagentExecution: () => undefined,
}));
// mock-isolation: Keep the fixture run nonterminal without loading the registry completion hooks.
vi.mock("./subagent-registry-completion.js", () => ({
  resolveSubagentKillTargetState: () => undefined,
}));
// mock-isolation: The fixture owns its kill callback independently of the live registry and owner locks.
vi.mock("./subagent-registry.js", () => ({
  withSubagentKillOwner: (_id: string, run: () => unknown) => run(),
}));
// mock-isolation: Record cancellation requests without mutating a session or stopping a real run.
vi.mock("./subagent-control-kill-runtime.js", () => ({ mutateSubagentRunForKill: test.cancel }));
// mock-isolation: A simulated cancellation must not settle live session controllers.
vi.mock("./subagent-control-kill-settlement.js", () => ({
  settleSubagentKillSources: async () => undefined,
}));
// mock-isolation: Use an observable fixture tree instead of enumerating registered descendants.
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
// mock-isolation: Admin selection must not acquire a transcript lease or initialize database admissions.
vi.mock("../../../config/sessions/transcript-lease.js", () => ({}));
// mock-isolation: Exclude delegated authority from unrelated process-wide agent runs.
vi.mock("../../../infra/agent-run-registry.js", () => ({}));
// mock-isolation: Keep the process-wide spawn completion registry out of synthetic cancellation.
vi.mock("../../accepted-session-spawn.js", () => ({}));
// mock-isolation: Reject accidental use of ambient gateway caller authority in an admin request.
vi.mock("../../tools/gateway-caller-context.js", () => ({}));
// mock-isolation: A fixture traversal must never capture or cancel real command executions.
vi.mock("./subagent-control-commands.js", () => ({}));
// mock-isolation: Prevent selection from consulting real requester and session scopes.
vi.mock("./subagent-control-scope.js", () => ({}));
// mock-isolation: The synthetic cancellation must not read or persist session state.
vi.mock("./subagent-control-session.js", () => ({}));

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
