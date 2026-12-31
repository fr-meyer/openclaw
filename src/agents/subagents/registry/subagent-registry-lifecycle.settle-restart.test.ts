import { afterEach, beforeEach, expect, it, vi } from "vitest";
import * as runtimeConfig from "../../../config/runtime-snapshot.js";
import { getAgentEventLifecycleGeneration } from "../../../infra/agent-events.js";
import { resetGatewayWorkAdmission } from "../../../process/gateway-work-admission.js";
import { createDeferredCore } from "../../../shared/deferred.js";
import { subagentTerminalTransition } from "../completion/subagent-terminal-transition.js";
import {
  SUBAGENT_ENDED_REASON_COMPLETE,
  SUBAGENT_ENDED_REASON_GATEWAY_RESTART,
  SUBAGENT_ENDED_REASON_KILLED,
} from "./subagent-lifecycle-events.js";
import { createSubagentRegistryCompletionRuntime } from "./subagent-registry-completion-runtime.js";
import { persistSubagentSessionTiming } from "./subagent-registry-helpers.js";
import {
  createLifecycleControllerFixture,
  createRunEntry,
  mutateLifecycleRun,
  readLifecycleRun,
} from "./subagent-registry-lifecycle-controller.test-support.js";
import type { SubagentCompletionRequest, SubagentRunRecord } from "./subagent-registry.types.js";
import { isSameSubagentRunOwner } from "./subagent-run-generation.js";

vi.mock("./subagent-registry-helpers.js", { spy: true });

beforeEach(() => {
  resetGatewayWorkAdmission();
  runtimeConfig.setRuntimeConfigSnapshot({});
  vi.mocked(persistSubagentSessionTiming).mockResolvedValue(undefined);
});
afterEach(runtimeConfig.clearRuntimeConfigSnapshot);

function fixture() {
  const entry = createRunEntry({ expectsCompletionMessage: true, generation: 2 });
  const runs = new Map([[entry.runId, entry]]);
  const beforeWrite = vi.fn();
  const controller = createLifecycleControllerFixture(
    { entry, runs, beforeWrite },
    {
      callGateway: async () => {
        throw new Error("Unexpected Gateway call");
      },
      cleanupBrowserSessionsForLifecycleEnd: vi.fn(async () => {}),
      ownersByEntry: new Map(),
    },
  );
  const retryTimers = new Set<ReturnType<typeof setTimeout>>();
  const recovery = createSubagentRegistryCompletionRuntime({
    runs,
    retryTimers,
    resumed: new Set(),
    completeSubagentRun: controller.completeSubagentRun,
    resumeRun() {
      throw new Error("Unexpected recovery fallback");
    },
  });
  return {
    entry,
    controller,
    beforeWrite,
    retryTimers,
    read: () => readLifecycleRun(entry),
    recover: (request: SubagentCompletionRequest) =>
      recovery.completeSubagentRunWithRecovery(request, "sweeper-restart-interrupted"),
  };
}

function restart(entry: SubagentRunRecord, confirmed: boolean): SubagentCompletionRequest {
  return {
    runId: entry.runId,
    expectedEntry: entry,
    triggerCleanup: false,
    ...(confirmed
      ? {
          restartResult: "confirmed" as const,
          reason: SUBAGENT_ENDED_REASON_COMPLETE,
          endedAt: 4_000,
          outcome: { status: "ok" as const },
          terminalReply: { disposition: "visible" as const, text: "saved answer" },
        }
      : {
          restartResult: "unconfirmed" as const,
          reason: SUBAGENT_ENDED_REASON_GATEWAY_RESTART,
          outcome: { status: "error" as const, error: "unconfirmed after restart" },
          terminalReply: { disposition: "empty" as const },
        }),
  };
}

function completeFirst(draft: SubagentRunRecord) {
  draft.execution = {
    ...draft.execution,
    status: "terminal",
    endedAt: 5_000,
    outcome: { status: "ok" },
  };
  draft.endedReason = SUBAGENT_ENDED_REASON_COMPLETE;
  draft.completion = {
    required: true,
    capturedAt: 5_000,
    resultText: "newer answer",
    terminalReply: { disposition: "visible", text: "newer answer" },
  };
}

function changeSession(draft: SubagentRunRecord) {
  draft.childSessionIdentity = { sessionId: "session-id", lifecycleRevision: "new-revision" };
}

for (const confirmed of [true, false]) {
  for (const change of [completeFirst, changeSession]) {
    it(`ignores restart evidence superseded by ${change.name} while waiting for the lock (confirmed=${confirmed})`, async () => {
      const { controller, entry, read, beforeWrite } = fixture();
      const observed = read();
      const acquire = controller.acquireTerminalCompletionLock.bind(controller);
      const release = await acquire(entry.runId);
      const queued = createDeferredCore();
      using lock = vi.spyOn(controller, "acquireTerminalCompletionLock");
      lock.mockImplementationOnce((id) => {
        const waiting = acquire(id);
        queued.resolve();
        return waiting;
      });
      const pending = controller.completeSubagentRun(restart(observed, confirmed));
      let published;
      try {
        await queued.promise;
        await mutateLifecycleRun(entry, change);
        published = read();
        expect(published).not.toBe(observed);
        expect(isSameSubagentRunOwner(published, observed)).toBe(true);
        beforeWrite.mockClear();
      } finally {
        release();
        await pending;
      }
      expect(beforeWrite).not.toHaveBeenCalled();
      expect(read()).toBe(published);
    });

    it(`keeps the original restart observation when ${change.name} precedes recovery (confirmed=${confirmed})`, async () => {
      const { entry, read, beforeWrite, recover, retryTimers } = fixture();
      const observed = read();
      await mutateLifecycleRun(entry, change);
      const published = read();
      expect(published).not.toBe(observed);
      expect(isSameSubagentRunOwner(published, observed)).toBe(true);
      beforeWrite.mockClear();
      await recover(restart(observed, confirmed));
      expect(beforeWrite).not.toHaveBeenCalled();
      expect(read()).toBe(published);
      expect(retryTimers.size).toBe(0);
    });
  }
  it(`settles a current restart observation (confirmed=${confirmed})`, async () => {
    const { read, beforeWrite, recover, retryTimers } = fixture();
    const request = restart(read(), confirmed);
    await recover(request);
    expect(beforeWrite).toHaveBeenCalled();
    expect(read()).toMatchObject({
      endedReason: request.reason,
      execution: { status: "terminal", outcome: request.outcome },
      completion: { terminalReply: request.terminalReply },
    });
    expect(retryTimers.size).toBe(0);
  });
}

it("keeps ordinary completion available after a new publication of the same run", async () => {
  const { controller, entry, read } = fixture();
  const observed = read();
  await mutateLifecycleRun(entry, (draft) => {
    draft.execution.startedAt = 2_500;
  });
  await controller.completeSubagentRun({
    ...restart(observed, true),
    restartResult: undefined,
  });
  expect(read().execution).toMatchObject({
    status: "terminal",
    startedAt: 2_500,
    outcome: { status: "ok" },
  });
});

type Stop = "accepted" | "provisional" | "callback" | "new lifecycle";

async function recoverAcrossStop(stop: Stop, endedAt?: number) {
  const { controller, entry, read, beforeWrite, recover, retryTimers } = fixture();
  const lifecycleGeneration = getAgentEventLifecycleGeneration();
  const accepted = stop === "accepted" || stop === "new lifecycle";
  await mutateLifecycleRun(entry, (draft) => {
    draft.execution.lifecycleGeneration =
      stop === "new lifecycle" ? "earlier-lifecycle" : lifecycleGeneration;
  });
  const observed = read();
  const acquire = controller.acquireTerminalCompletionLock.bind(controller);
  const release = await acquire(entry.runId);
  const queued = createDeferredCore();
  using lock = vi.spyOn(controller, "acquireTerminalCompletionLock");
  lock.mockImplementationOnce((id) => {
    const waiting = acquire(id);
    queued.resolve();
    return waiting;
  });
  const pending = recover({ ...restart(observed, endedAt !== undefined), endedAt });
  let stopped;
  try {
    await queued.promise;
    if (accepted) {
      await mutateLifecycleRun(entry, (draft) => {
        draft.killIntent = {
          requestedAt: 5_000,
          reason: "killed",
          lifecycleGeneration,
          sessionId: observed.childSessionIdentity?.sessionId,
          sessionLifecycleRevision: observed.childSessionIdentity?.lifecycleRevision,
        };
      });
    }
    await mutateLifecycleRun(entry, (draft) => {
      const outcome = { status: "error" as const, error: "agent run aborted" };
      const result =
        stop === "callback"
          ? subagentTerminalTransition.complete(
              controller,
              {
                runId: draft.runId,
                reason: SUBAGENT_ENDED_REASON_KILLED,
                outcome,
                triggerCleanup: true,
                endedAt: 5_100,
              },
              draft,
              {
                now: 5_100,
                suppressSessionEffects: false,
                structuredOutput: undefined,
                capture: {
                  resultText: null,
                  capturedAt: 5_100,
                  outcome,
                  transcriptTarget: undefined,
                },
              },
            )
          : subagentTerminalTransition.terminate(draft, {
              now: 5_100,
              reason: "killed",
              getRuntimeConfig: () => ({}),
              killClaim: draft.killIntent,
            });
      if (!result) {
        throw new Error("Expected Stop to publish");
      }
      Object.assign(draft, result.entry);
    });
    stopped = read();
    expect(stopped).not.toBe(observed);
    expect(isSameSubagentRunOwner(stopped, observed)).toBe(true);
    expect(stopped).toMatchObject({
      endedReason: SUBAGENT_ENDED_REASON_KILLED,
      execution: { status: "terminal", endedAt: 5_100, lifecycleGeneration },
      killReconciliation: { killedAt: accepted ? 5_000 : 5_100 },
    });
    expect(stopped.killReconciliation?.taskCancellationAccepted).toBe(accepted || undefined);
    expect(stopped.completion).toEqual(
      stop === "callback"
        ? { required: true, resultText: null, capturedAt: 5_100 }
        : observed.completion,
    );
    beforeWrite.mockClear();
  } finally {
    release();
    await pending;
  }
  expect(retryTimers.size).toBe(0);
  return { stopped, settled: read(), beforeWrite };
}

it.each([
  { stop: "accepted", endedAt: 4_999 },
  { stop: "provisional", endedAt: 5_101 },
  { stop: "callback", endedAt: 4_999 },
] as const)(
  "recovers a confirmed answer at $endedAt across Stop ($stop)",
  async ({ stop, endedAt }) => {
    const { settled, beforeWrite } = await recoverAcrossStop(stop, endedAt);
    expect(beforeWrite).toHaveBeenCalled();
    expect(settled).toMatchObject({
      endedReason: SUBAGENT_ENDED_REASON_COMPLETE,
      execution: { status: "terminal", endedAt, outcome: { status: "ok" } },
      completion: {
        resultText: "saved answer",
        terminalReply: { disposition: "visible", text: "saved answer" },
      },
    });
    expect(settled.killReconciliation).toBeUndefined();
  },
);

it.each([
  { stop: "accepted", endedAt: 5_000 },
  { stop: "accepted", endedAt: 5_001 },
  { stop: "accepted", endedAt: undefined },
  { stop: "provisional", endedAt: undefined },
  { stop: "callback", endedAt: undefined },
  { stop: "new lifecycle", endedAt: 4_999 },
] as const)(
  "leaves Stop intact on restart ($stop, answer at $endedAt)",
  async ({ stop, endedAt }) => {
    const { stopped, settled, beforeWrite } = await recoverAcrossStop(stop, endedAt);
    expect(beforeWrite).not.toHaveBeenCalled();
    expect(settled).toBe(stopped);
  },
);
