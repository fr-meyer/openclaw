import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createDeferred, withinTest } from "../../../test/helpers/promise.js";
import {
  createAdmittedRunOperatorAuthority,
  createOperationalRunInstanceRef,
} from "../../agents/admitted-run-context.js";
import {
  getGatewayToolCallerIdentity,
  withGatewayToolCallerIdentity,
} from "../../agents/tools/gateway-caller-context.js";
import { captureSessionControlAuthority } from "../../agents/tools/sessions-operator-authority.js";
import { readOperatorToolGatewayAuthority } from "../../gateway/operator-tool-gateway-authority.js";
import { withOperatorToolGatewayAuthority } from "../../gateway/server-plugin-in-process-dispatch.js";
import { scheduleFollowupDrainAfterReplyOperationClear } from "./agent-runner-core.js";
import type { AgentTurnParams } from "./agent-runner-execution.types.js";
import type { admitFollowupTurn } from "./followup-turn-admission.js";
import {
  createFollowupTurnTestTypingController,
  createFollowupTurnTestTurn,
  getFollowupTurnTestState,
  resetFollowupTurnTestState,
} from "./followup-turn-execution.test-support.js";
import {
  clearFollowupQueueForTest,
  createQueueSettings,
  createQueueTestRun,
} from "./queue.test-helpers.js";
import { scheduleFollowupDrain } from "./queue/drain.js";
import { enqueueFollowupRun } from "./queue/enqueue.js";
import { getExistingFollowupQueue } from "./queue/state.js";
import { FollowupRunDeferredError, type FollowupRun } from "./queue/types.js";
import { createTestReplyOperation } from "./reply-run-registry.test-helpers.js";

// Native queue, original-source issuer/assertions, bootstrap comparator and both
// ALS implementations stay real. Only database admission, model execution and
// delivery use the same isolated seams as followup-runner.turn-callbacks.test.ts.
// mock-isolation: Keep database/compaction admission outside this original-source queue-to-execution proof.
vi.mock("./followup-turn-admission.js", () => ({
  admitFollowupTurn: async ({ queued }: Parameters<typeof admitFollowupTurn>[0]) => {
    const turn = createFollowupTurnTestTurn({ runId: `unit-${queued.prompt}`, queued });
    operations.set(queued.prompt, turn.operation.abortSignal);
    return { kind: "admitted", turn };
  },
}));
// mock-isolation: Aborted test turns have no usage to persist; keep accounting's session writers unloaded.
vi.mock("./agent-runner-result-accounting.js", () => ({
  accountFollowupTurn: async () => undefined,
}));
// mock-isolation: Suppress test-turn delivery without loading outbound transport/plugin runtimes.
vi.mock("./followup-delivery.js", () => ({
  resolveFollowupDeliveryDecision: async () => ({ kind: "suppress", reason: "aborted" }),
  deliverFollowupDecision: async () => ({ kind: "completed", payloads: [] }),
}));

const { createFollowupRunner } = await import("./followup-runner.js");
const state = getFollowupTurnTestState();
const key = "followup-original-authority";
const operations = new Map<string, AbortSignal>();

// Unit-issued host source, not an authenticated operator or real Stop fixture.
function originalSource(profileId: string, controller = new AbortController()) {
  return createAdmittedRunOperatorAuthority({
    profileId,
    scopes: ["operator.write"],
    signal: controller.signal,
    assertCurrent: () => controller.signal.throwIfAborted(),
  });
}
async function withUnrelatedInvocation(run: () => Promise<void>) {
  const unrelated = originalSource("unrelated-drain-owner");
  let current = true;
  try {
    return await withGatewayToolCallerIdentity(
      {
        agentId: "unrelated",
        sessionKey: "agent:unrelated:drain",
        operationalRunInstance: createOperationalRunInstanceRef("unrelated-drain"),
        operatorAuthority: unrelated,
        receiptAuthority: () => current,
      },
      () =>
        withOperatorToolGatewayAuthority(
          { scopes: [...unrelated.scopes], operatorRunAuthority: unrelated },
          run,
        ),
    );
  } finally {
    current = false;
  }
}
function runner() {
  return createFollowupRunner({
    typing: createFollowupTurnTestTypingController(),
    typingMode: "never",
    defaultModel: "gpt-test",
    opts: {},
  });
}
function observeExecution(params: AgentTurnParams, expected: FollowupRun) {
  let bootstrapAllowed: boolean | undefined;
  let bootstrapError: unknown;
  // Record the real guard's result, including any denial. Assertions run outside
  // the model seam so product failure handling cannot swallow a test assertion.
  try {
    bootstrapAllowed = captureSessionControlAuthority(params.opts?.operatorAuthority)?.allows(
      "operator.write",
    );
  } catch (error) {
    bootstrapError = error;
  }
  return {
    caller: getGatewayToolCallerIdentity(),
    invocation: readOperatorToolGatewayAuthority(),
    authority: params.opts?.operatorAuthority,
    expected,
    abortSignal: params.opts?.abortSignal,
    expectedAbortSignal: operations.get(expected.prompt),
    toolsAllow: params.opts?.toolsAllow,
    disableTools: params.opts?.disableTools,
    bootstrapAllowed,
    bootstrapError,
  };
}
function assertOriginalAtExecution(snapshot: ReturnType<typeof observeExecution>) {
  expect(snapshot.caller).toBeUndefined();
  expect(snapshot.invocation).toBeUndefined();
  expect(snapshot.authority).toBe(snapshot.expected.operatorAuthority);
  expect(snapshot.abortSignal).toBe(snapshot.expectedAbortSignal);
  expect(snapshot.toolsAllow).toBe(snapshot.expected.toolsAllow);
  expect(snapshot.disableTools).toBe(snapshot.expected.disableTools);
  expect(snapshot.bootstrapError).toBeUndefined();
  expect(snapshot.bootstrapAllowed).toBe(true);
}
beforeEach(() => {
  vi.useFakeTimers();
  resetFollowupTurnTestState();
  operations.clear();
});
afterEach(() => {
  clearFollowupQueueForTest(key);
  vi.useRealTimers();
});

describe("actual queued-turn original-source boundary", () => {
  it.for(["before drain", "enqueue during drain", "deferred restart"] as const)(
    "clears an expired unrelated caller/operator on every item and preserves its source through %s",
    async (scenario, { signal }) => {
      const entryGate = createDeferred();
      const firstStarted = createDeferred();
      const releaseFirst = createDeferred();
      const completed = [createDeferred(), createDeferred()];
      const items = new Map<string, FollowupRun>();
      const nativeRunner = runner();
      const incoming: Array<{
        item: string;
        caller: ReturnType<typeof getGatewayToolCallerIdentity>;
        invocation: ReturnType<typeof readOperatorToolGatewayAuthority>;
      }> = [];
      const snapshots: Array<ReturnType<typeof observeExecution>> = [];
      const executed: string[] = [];
      let attempts = 0;
      const callback = async (queued: FollowupRun) => {
        await entryGate.promise;
        // Prove the problematic ALS is actually present immediately before entry.
        incoming.push({
          item: queued.prompt,
          caller: getGatewayToolCallerIdentity(),
          invocation: readOperatorToolGatewayAuthority(),
        });
        await nativeRunner(queued);
      };
      state.execute.mockImplementation(async (params: AgentTurnParams) => {
        const item = params.followupRun.prompt;
        snapshots.push(observeExecution(params, items.get(item)!));
        if (++attempts === 1) {
          firstStarted.resolve();
          await releaseFirst.promise;
          if (scenario === "deferred restart") {
            throw new FollowupRunDeferredError("unit lane busy");
          }
        }
        executed.push(item);
        return { runId: `unit-${item}`, outcome: { kind: "aborted", reason: "user" } };
      });
      const enqueue = (item: "B" | "C", index: number) => {
        const queued = createQueueTestRun({ prompt: item, messageId: item });
        queued.run.sessionKey = key;
        queued.operatorAuthority = originalSource(`original-${item}`);
        queued.toolsAllow = ["sessions_history"];
        queued.disableTools = false;
        queued.turnAdoptionLifecycle = {
          admission: "cancel-only",
          onAdopted() {},
          onSettled: () => completed[index]!.resolve(),
        };
        items.set(item, queued);
        expect(
          enqueueFollowupRun(
            key,
            queued,
            createQueueSettings({ mode: "followup" }),
            "none",
            callback,
            false,
          ),
        ).toBe(true);
      };
      enqueue("B", 0);
      if (scenario !== "enqueue during drain") {
        enqueue("C", 1);
      }
      try {
        await withUnrelatedInvocation(async () => scheduleFollowupDrain(key, callback));
        entryGate.resolve();
        await withinTest(firstStarted.promise, signal);
        if (scenario === "enqueue during drain") {
          enqueue("C", 1);
        } else if (scenario === "deferred restart") {
          scheduleFollowupDrain(key, callback);
        }
        releaseFirst.resolve();
        await withinTest(Promise.all(completed.map((item) => item.promise)), signal);
        await vi.runAllTimersAsync();
        expect(getExistingFollowupQueue(key)).toBeUndefined();
        expect(executed).toEqual(["B", "C"]);
        expect(incoming.map(({ item }) => item)).toEqual(
          scenario === "deferred restart" ? ["B", "B", "C"] : ["B", "C"],
        );
        for (const entry of incoming) {
          expect(entry.caller?.agentId).toBe("unrelated");
          expect(entry.invocation?.signal.aborted).toBe(true);
        }
        expect(snapshots).toHaveLength(incoming.length);
        for (const snapshot of snapshots) {
          assertOriginalAtExecution(snapshot);
        }
      } finally {
        entryGate.resolve();
        releaseFirst.resolve();
      }
    },
  );

  it("defers the actual after-clear callback then clears the unrelated clearing owner at execution", async ({
    signal,
  }) => {
    const queued = createQueueTestRun({ prompt: "after-clear", messageId: "after-clear" });
    queued.operatorAuthority = originalSource("original-after-clear");
    const settled = createDeferred();
    queued.turnAdoptionLifecycle = {
      admission: "cancel-only",
      onAdopted() {},
      onSettled: () => settled.resolve(),
    };
    const canonicalRunner = runner();
    const gate = createDeferred();
    let inheritedCaller: ReturnType<typeof getGatewayToolCallerIdentity>;
    let inheritedInvocation: ReturnType<typeof readOperatorToolGatewayAuthority>;
    let snapshot: ReturnType<typeof observeExecution> | undefined;
    const entered = vi.fn();
    const callback = async (item: FollowupRun) => {
      await gate.promise;
      inheritedCaller = getGatewayToolCallerIdentity();
      inheritedInvocation = readOperatorToolGatewayAuthority();
      entered();
      await canonicalRunner(item);
    };
    state.execute.mockImplementation(async (params: AgentTurnParams) => {
      snapshot = observeExecution(params, queued);
      return { runId: "after-clear", outcome: { kind: "aborted", reason: "user" } };
    });
    expect(
      enqueueFollowupRun(
        key,
        queued,
        createQueueSettings({ mode: "followup" }),
        "none",
        callback,
        false,
      ),
    ).toBe(true);
    // The native fixture registers a real active ReplyOperation. The real callback
    // must stay parked until a different invocation actually completes that owner.
    const replyOperation = createTestReplyOperation({
      sessionKey: key,
      sessionId: queued.run.sessionId,
    });
    scheduleFollowupDrainAfterReplyOperationClear({
      operation: replyOperation,
      queueKey: key,
      runFollowup: callback,
    });
    expect(entered).not.toHaveBeenCalled();
    expect(state.execute).not.toHaveBeenCalled();
    try {
      await withUnrelatedInvocation(async () => replyOperation.complete());
      gate.resolve();
      await withinTest(settled.promise, signal);
      await vi.runAllTimersAsync();
      expect(entered).toHaveBeenCalledOnce();
      expect(state.execute).toHaveBeenCalledOnce();
      expect(inheritedCaller?.agentId).toBe("unrelated");
      expect(inheritedInvocation?.signal.aborted).toBe(true);
      expect(snapshot).toBeDefined();
      assertOriginalAtExecution(snapshot!);
    } finally {
      gate.resolve();
      replyOperation.complete();
    }
  });

  it("does not re-admit an actually aborted original source under an unrelated caller", async () => {
    const controller = new AbortController();
    const queued = createQueueTestRun({ prompt: "must-not-run", messageId: "original-aborted" });
    queued.operatorAuthority = originalSource("original-aborted", controller);
    const adopted = vi.fn();
    const settled = vi.fn();
    queued.turnAdoptionLifecycle = {
      admission: "cancel-only",
      onAdopted: adopted,
      onSettled: settled,
    };
    controller.abort(new Error("unit original source revoked"));
    expect(() => queued.operatorAuthority?.assertCurrent()).toThrow("unit original source revoked");
    await withUnrelatedInvocation(async () => runner()(queued));
    expect(state.execute).not.toHaveBeenCalled();
    expect(adopted).not.toHaveBeenCalled();
    expect(settled).toHaveBeenCalledOnce();
  });
});
