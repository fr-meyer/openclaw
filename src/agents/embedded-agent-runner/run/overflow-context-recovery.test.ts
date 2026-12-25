import { describe, expect, it, vi } from "vitest";
import type { SessionTranscriptRuntimeTarget } from "../../../config/sessions/session-accessor.types.js";
import { OPENCLAW_EMBEDDED_CONTEXT_ENGINE_HOST } from "../../../context-engine/host-compat.js";
import { buildContextEngineRuntimeSettings } from "../../../context-engine/runtime-settings.js";
import type { ContextEngine } from "../../../context-engine/types.js";
import { getAgentRunLifecycleGeneration } from "../../../infra/agent-run-registry.js";
import * as providerFailover from "../../../plugins/provider-failover.js";
import { createUserTurnTranscriptRecorder } from "../../../sessions/user-turn-transcript.js";
import { prepareSystemAgentRunAdmission } from "../../admitted-run-context.js";
import { clearBoundaryMaintenance, isEngineCompactionDeclined } from "../../context-pressure.js";
import { buildAssistantFailoverSignal } from "../../embedded-agent-helpers/assistant-message-failures.js";
import { classifyFailoverSignal } from "../../failover/classify.js";
import { SessionManager } from "../../sessions/session-manager.js";
import { buildEmbeddedRunnerAssistant } from "../../test-helpers/embedded-agent-runner-e2e-fixtures.js";
import { makeAttemptResult } from "../run.overflow-compaction.fixture.js";
import { createUsageAccumulator } from "../usage-accumulator.js";
import { submitEmbeddedAttemptPrompt } from "./attempt-prompt-submit.js";
import { createBaseInput, createSession } from "./attempt-prompt-submit.test-support.js";
import { readCompactionAccountingRecorder } from "./compaction-accounting-bridge.js";
import { createEmbeddedRunCompactionRuntime } from "./compaction-runtime.js";
import { createEmbeddedRunContextRecoveryState } from "./context-recovery-state.js";
import {
  compactForEngineRequest,
  recoverEmbeddedRunOverflow,
} from "./overflow-context-recovery.js";
import { createEmbeddedRunSessionPromptState } from "./session-prompt-state.js";

type RecoveryParams = Parameters<typeof recoverEmbeddedRunOverflow>[0];
type RecoveryInput = Omit<RecoveryParams, "attempt" | "runParams"> & {
  runParams: RecoveryParams["runParams"] & { sessionTarget: SessionTranscriptRuntimeTarget };
};
type PromptState = Awaited<ReturnType<typeof createEmbeddedRunSessionPromptState>>;

async function withRecovery(
  manager: SessionManager,
  runId: string,
  check: (input: RecoveryInput, promptState: PromptState) => Promise<void>,
  sessionKey = `agent:main:${manager.getSessionId()}`,
) {
  const sessionId = manager.getSessionId();
  const identity = { agentId: "main", sessionId, sessionKey };
  const admission = prepareSystemAgentRunAdmission({}, runId, "main", "recovery-test");
  try {
    const runParams = {
      admittedRunContext: await admission.admit("embedded"),
      runId,
      sessionId,
      sessionKey,
      sessionFile: sessionKey,
      sessionTarget: { ...identity, storePath: "/tmp/unused-in-memory-recovery.sqlite" },
      sessionManager: manager,
      config: {},
      workspaceDir: "/tmp/workspace",
      prompt: "continue",
      timeoutMs: 1_000,
    };
    await using sessionPromptState = await createEmbeddedRunSessionPromptState({
      runParams,
      sessionAgentId: "main",
      resolvedSessionKey: sessionKey,
      lifecycleGeneration: getAgentRunLifecycleGeneration(),
      onInterrupt: () => {},
    });
    const contextEngine: ContextEngine = {
      info: { id: "fixture", name: "Fixture engine" },
      ingest: async () => ({ ingested: true }),
      assemble: async ({ messages }) => ({ messages, estimatedTokens: 0 }),
      compact: async () => {
        throw new Error("compaction budget is exhausted");
      },
    };
    const promptError = new Error("Context window exceeded for this request");
    const input: RecoveryInput = {
      ...createEmbeddedRunCompactionRuntime({
        runParams,
        contextEngine,
        hookRunner: null,
        hookContext: { ...identity, workspaceDir: runParams.workspaceDir },
        sessionPromptState,
      }),
      runParams,
      state: createEmbeddedRunContextRecoveryState(),
      contextEngine,
      contextTokenBudget: 200_000,
      genericCompactionRecoveryAllowed: true,
      aborted: false,
      signalOwnedInterruption: false,
      promptError,
      attemptCompactionCount: 0,
      runtimeAuthPlan: undefined,
      resolvedSessionKey: sessionKey,
      sessionAgentId: "main",
      agentDir: "/tmp/agent",
      workspaceDir: runParams.workspaceDir,
      modelSelection: {
        provider: "fixture-provider",
        model: "fixture-model",
        authProfileIdSource: "auto",
      },
      harnessRuntime: "openclaw",
      thinkLevel: "off",
      resolveContextEnginePluginId: () => undefined,
      buildRuntimeSettings: ({ tokenBudget, degradedReason }) =>
        buildContextEngineRuntimeSettings({
          contextEngineHost: OPENCLAW_EMBEDDED_CONTEXT_ENGINE_HOST,
          promptTokenBudget: tokenBudget,
          degradedReason,
        }),
      getActiveSession: () => ({
        id: sessionPromptState.sessionId,
        file: sessionPromptState.sessionFile,
        target: sessionPromptState.sessionTarget,
      }),
      prepareCurrentTranscriptRetry: () => {},
      prepareCompactedTranscriptRetry: async () => {},
      markOwnedTranscriptRetry: () => {},
      usageAccumulator: createUsageAccumulator(),
    };
    await check(input, sessionPromptState);
  } finally {
    admission.close();
  }
}

it.each(["current", "wrong-store", "unkeyed", "other-control"])(
  "checks the original turn after an internal continuation overflows (%s)",
  async (scenario) => {
    await withRecovery(
      SessionManager.inMemory("/tmp/workspace"),
      "run-continuation-overflow",
      async (input, state) => {
        const message = {
          role: "user" as const,
          content: "transcript prompt",
          timestamp: 1,
          ...(scenario === "unkeyed" ? {} : { idempotencyKey: "turn:original" }),
        };
        const recorder = createUserTurnTranscriptRecorder({ message, target: () => undefined });
        input.runParams.userTurnTranscriptRecorder = recorder;
        recorder.markRuntimePersisted(message, {
          ...input.runParams.sessionTarget,
          ...(scenario === "wrong-store" ? { storePath: "/tmp/unrelated.sqlite" } : {}),
          generation: "first",
          entryId: "original",
          rawSeq: 1,
          effectiveParentId: null,
          activeMessagePosition: 0,
        });
        state.continueFromCurrentTranscript({
          unsettledTail: true,
          includeToolFailureInstruction: true,
        });
        if (scenario === "other-control") {
          state.activateInternalPrompt("unrelated internal prompt");
        }
        expect(state.activePrompt.internal).toBe(true);
        const outcome = await recoverEmbeddedRunOverflow({
          ...input,
          attemptCompactionCount: 1,
          attempt: makeAttemptResult({
            replayMetadata: { replaySafe: false, hadPotentialSideEffects: true },
          }),
          prepareOverflowRetry: state.prepareOverflowRetry,
          markOwnedTranscriptRetry: state.markOwnedTranscriptRetry,
        });
        if (scenario !== "current") {
          expect(outcome).toMatchObject({ action: "surface", kind: "context_overflow" });
          expect(state.activePrompt.internal).toBe(true);
          expect(state.activePrompt.replayCurrentTranscript).toBeUndefined();
          return;
        }
        expect(outcome).toEqual({ action: "retry" });
        expect(state.activePrompt.override).toBeUndefined();
        expect(state.activePrompt.replayCurrentTranscript).toEqual({
          requireCurrentRequest: true,
          includeToolFailureInstruction: true,
        });
        const { activeSession } = createSession();
        activeSession.messages.splice(0, activeSession.messages.length, message);
        const promptActiveSession = vi.fn(async () => {});
        const base = createBaseInput();
        const submission = {
          ...base,
          activeSession,
          promptActiveSession,
          attempt: {
            ...base.attempt,
            userTurnTranscriptRecorder: recorder,
            suppressNextUserMessagePersistence: state.suppressNextUserMessagePersistence,
            skipPreparedUserTurnMessage: state.activePrompt.internal,
            replayCurrentTranscript: state.activePrompt.replayCurrentTranscript,
          },
        };
        await submitEmbeddedAttemptPrompt(submission);
        expect(promptActiveSession).toHaveBeenCalledExactlyOnceWith(
          message.content,
          expect.objectContaining({ persistedUserIdempotencyKey: "turn:original" }),
        );
        activeSession.agent.reset();
        await expect(submitEmbeddedAttemptPrompt(submission)).rejects.toThrow(/context overflow/i);
        expect(promptActiveSession).toHaveBeenCalledOnce();
      },
    );
  },
);

it("rejects a changed active transcript without losing a known compaction", async () => {
  const adoptCompactionTranscript = vi.fn(async () => undefined);
  const afterHook = vi.fn(async () => {});
  const prepareCurrentTranscriptRetry = vi.fn();
  await withRecovery(
    SessionManager.inMemory("/tmp/workspace"),
    "run-owner-change",
    async (input, sessionPromptState) => {
      input.contextEngine.compact = async () => {
        sessionPromptState.capturePreparedCompactionTarget({
          sessionId: "session-2",
          sessionFile: "agent:main:session-2",
          sessionTarget: {
            ...input.runParams.sessionTarget,
            sessionId: "session-2",
          },
        });
        return {
          ok: true,
          compacted: true,
          result: { summary: "done", tokensBefore: 200_001, tokensAfter: 80_000 },
        };
      };

      await expect(
        recoverEmbeddedRunOverflow({
          ...input,
          prepareRecoverySession: async () => {
            throw new Error("unexpected transcript rewrite");
          },
          attempt: makeAttemptResult({
            promptError: input.promptError,
            promptErrorSource: "precheck",
            replayMetadata: { replaySafe: false, hadPotentialSideEffects: true },
          }),
          runOwnsCompactionAfterHook: afterHook,
          adoptCompactionTranscript,
          prepareCurrentTranscriptRetry,
        }),
      ).rejects.toThrow("active session changed after recovery transcript preparation");

      expect(input.state).toMatchObject({
        autoCompactionCount: 1,
        lastCompactionTokensAfter: 80_000,
      });
      expect(adoptCompactionTranscript).not.toHaveBeenCalled();
      expect(afterHook).not.toHaveBeenCalled();
      expect(prepareCurrentTranscriptRetry).not.toHaveBeenCalled();
    },
    "agent:main:session-1",
  );
});

describe("earlier-history rejection", () => {
  const rejection = (rejectedEarlierItem?: string) =>
    buildEmbeddedRunnerAssistant({
      stopReason: "error",
      errorMessage:
        "400 messages.1.content.0.tool_result: all content must be type `text` if `is_error` is true",
      content: [],
      ...(rejectedEarlierItem ? { rejectedEarlierItem } : {}),
    });
  const replaySafe = { replaySafe: true, hadPotentialSideEffects: false };

  it("compacts once to the minimum tail, tells the person, and retries; a second rejection stays terminal", async () => {
    await withRecovery(SessionManager.inMemory("/tmp/workspace"), "run-rejected", async (input) => {
      const recorders: unknown[] = [];
      const compact = vi.fn(async (params: Parameters<typeof input.contextEngine.compact>[0]) => {
        recorders.push(readCompactionAccountingRecorder(params.runtimeContext));
        return {
          ok: true,
          compacted: true,
          result: { summary: "done", tokensBefore: 20_000, tokensAfter: 2_000 },
        };
      });
      input.contextEngine.compact = compact;
      const onCompactionHookMessages = vi.fn();
      const prepareCompactedTranscriptRetry = vi.fn(async () => {});
      const recovery = {
        ...input,
        promptError: null,
        assistantOverflowCandidate: { message: rejection("messages.1"), classification: null },
        attempt: makeAttemptResult({ replayMetadata: replaySafe }),
        onCompactionHookMessages,
        prepareCompactedTranscriptRetry,
      };

      const first = await recoverEmbeddedRunOverflow(recovery);
      const second = await recoverEmbeddedRunOverflow(recovery);

      expect([first, second]).toEqual([{ action: "retry" }, { action: "none" }]);
      expect(compact).toHaveBeenCalledOnce();
      // The rejected row usually sits in the configured tail; this compaction summarizes it.
      expect(recorders[0]).toMatchObject({ minimumTail: true });
      expect(onCompactionHookMessages).toHaveBeenCalledExactlyOnceWith({
        phase: "after",
        messages: [expect.stringContaining("including the recent turns")],
      });
      expect(prepareCompactedTranscriptRetry).toHaveBeenCalledOnce();
    });
  });

  it("does not compact a rejection the transport did not attribute to earlier history", async () => {
    await withRecovery(
      SessionManager.inMemory("/tmp/workspace"),
      "run-unattributed",
      async (input) => {
        const compact = vi.fn();
        input.contextEngine.compact = compact;
        await expect(
          recoverEmbeddedRunOverflow({
            ...input,
            promptError: null,
            assistantOverflowCandidate: { message: rejection(), classification: null },
            attempt: makeAttemptResult({ replayMetadata: replaySafe }),
          }),
        ).resolves.toEqual({ action: "none" });
        expect(compact).not.toHaveBeenCalled();
      },
    );
  });

  it("stays terminal when compaction cannot remove anything", async () => {
    await withRecovery(
      SessionManager.inMemory("/tmp/workspace"),
      "run-unshrinkable",
      async (input) => {
        const compact = vi.fn(async () => ({
          ok: true,
          compacted: false,
          reason: "Nothing to compact (session too small)",
        }));
        input.contextEngine.compact = compact;
        const onCompactionHookMessages = vi.fn();
        await expect(
          recoverEmbeddedRunOverflow({
            ...input,
            promptError: null,
            assistantOverflowCandidate: { message: rejection("messages.1"), classification: null },
            attempt: makeAttemptResult({ replayMetadata: replaySafe }),
            onCompactionHookMessages,
          }),
        ).resolves.toEqual({ action: "none" });
        expect(compact).toHaveBeenCalledOnce();
        expect(onCompactionHookMessages).not.toHaveBeenCalled();
      },
    );
  });
});

describe("provider overflow admission", () => {
  const replaySafe = { replaySafe: true, hadPotentialSideEffects: false };

  it.each([
    {
      name: "a provider input overflow",
      errorMessage: "400 Your input exceeds the context window of this model",
      action: "retry",
    },
    {
      name: "a local model input overflow",
      errorMessage:
        '400 " Trying to keep the first 15857 tokens when context the overflows. However, the model is loaded with context length of only 4096 tokens, which is not enough. Try to load the model with a larger context length, or provide a shorter input. Error Data: n/a, Additional Data: n/a"',
      action: "retry",
    },
    {
      name: "an invalid reasoning setting",
      errorMessage:
        "400 Invalid 'reasoning_effort' value: 'off'. Supported values: none, minimal, low, medium, high, xhigh.",
      action: "none",
    },
    {
      name: "a prompt template rejection",
      errorMessage:
        "400 Failed to apply prompt template. The model is loaded with context length of only 4096 tokens.",
      action: "none",
    },
    {
      name: "a validation code named in rejected text",
      errorMessage: "500 Unsupported parameter: context_length_exceeded",
      errorCode: "unknown_parameter",
      errorType: "invalid_request_error",
      action: "none",
    },
    {
      name: "a structured provider refusal",
      errorMessage: "Anthropic refusal: prompt is too long.",
      diagnostics: [{ type: "provider_refusal", timestamp: 1 }],
      action: "none",
    },
    {
      name: "an unrelated current prompt failure",
      errorMessage: "400 Your input exceeds the context window of this model",
      promptError:
        "400 Invalid 'reasoning_effort' value: 'off'. Supported values: none, minimal, low, medium, high, xhigh.",
      action: "none",
    },
  ] as const)("recovers only admitted context pressure for $name", async (scenario) => {
    const { action, name: _name, ...fields } = scenario;
    const { promptError, diagnostics, ...assistantFields } = {
      promptError: undefined,
      diagnostics: undefined,
      ...fields,
    };
    const providerLookup = vi
      .spyOn(providerFailover, "classifyProviderFailoverSignalWithPlugin")
      .mockImplementation(() => {
        throw new Error("Overflow recovery fixture reached the provider registry");
      });
    try {
      await withRecovery(
        SessionManager.inMemory("/tmp/workspace"),
        "run-overflow",
        async (input) => {
          const compact = vi.fn(async () => ({
            ok: true,
            compacted: true,
            result: { summary: "done", tokensBefore: 20_000, tokensAfter: 2_000 },
          }));
          input.contextEngine.compact = compact;
          const markOwnedTranscriptRetry = vi.fn();
          const prepareCompactedTranscriptRetry = vi.fn(async () => {});
          const message = buildEmbeddedRunnerAssistant({
            stopReason: "error",
            ...assistantFields,
            ...(diagnostics ? { diagnostics: [...diagnostics] } : {}),
          });
          const classification = classifyFailoverSignal(buildAssistantFailoverSignal(message), {
            providerPlugin: null,
          });

          await expect(
            recoverEmbeddedRunOverflow({
              ...input,
              promptError: promptError ? new Error(promptError) : null,
              assistantOverflowCandidate: { message, classification },
              assistantErrorText: message.errorMessage,
              attempt: makeAttemptResult({ replayMetadata: replaySafe }),
              markOwnedTranscriptRetry,
              prepareCompactedTranscriptRetry,
            }),
          ).resolves.toEqual({ action });

          const effects = action === "retry" ? 1 : 0;
          expect(compact).toHaveBeenCalledTimes(effects);
          expect(markOwnedTranscriptRetry).toHaveBeenCalledTimes(effects);
          expect(prepareCompactedTranscriptRetry).toHaveBeenCalledTimes(effects);
        },
      );
      expect(providerLookup).not.toHaveBeenCalled();
    } finally {
      providerLookup.mockRestore();
    }
  });
});

it.each([false, true])(
  "surfaces failed compaction with the completed-action caution only when needed (%s)",
  async (hadPotentialSideEffects) => {
    await withRecovery(
      SessionManager.inMemory("/tmp/workspace"),
      "run-failed-overflow-compaction",
      async (input) => {
        const compact = vi.fn(async () => ({
          ok: false,
          compacted: false,
          reason: "compaction unavailable",
        }));
        input.contextEngine.compact = compact;
        const markOwnedTranscriptRetry = vi.fn();
        const prepareCurrentTranscriptRetry = vi.fn();
        const prepareCompactedTranscriptRetry = vi.fn(async () => {});

        const outcome = await recoverEmbeddedRunOverflow({
          ...input,
          promptError: new Error("Context overflow: prompt is too long"),
          attempt: makeAttemptResult({
            replayMetadata: { replaySafe: !hadPotentialSideEffects, hadPotentialSideEffects },
          }),
          markOwnedTranscriptRetry,
          prepareCurrentTranscriptRetry,
          prepareCompactedTranscriptRetry,
        });

        expect(compact).toHaveBeenCalledOnce();
        expect(markOwnedTranscriptRetry).not.toHaveBeenCalled();
        expect(prepareCurrentTranscriptRetry).not.toHaveBeenCalled();
        expect(prepareCompactedTranscriptRetry).not.toHaveBeenCalled();
        expect(outcome).toMatchObject({
          action: "surface",
          kind: "compaction_failure",
          errorText: expect.stringContaining("compaction unavailable"),
          userText: expect.stringContaining("Use /reset (or /new)"),
        });
        expect(outcome).toHaveProperty(
          "userText",
          hadPotentialSideEffects
            ? expect.stringContaining("Completed tool actions were not replayed")
            : expect.not.stringContaining("Completed tool actions were not replayed"),
        );
      },
    );
  },
);

it.each([false, true])(
  "allows one overflow retry after in-attempt compaction (settled tool effects=%s)",
  async (hadPotentialSideEffects) => {
    await withRecovery(
      SessionManager.inMemory("/tmp/workspace"),
      "run-already-compacted",
      async (input) => {
        const compact = vi.spyOn(input.contextEngine, "compact");
        const markOwnedTranscriptRetry = vi.fn();
        const prepareCurrentTranscriptRetry = vi.fn();
        const prepareCompactedTranscriptRetry = vi.fn(async () => {});
        const recovery = {
          ...input,
          attemptCompactionCount: 1,
          attempt: makeAttemptResult({
            replayMetadata: { replaySafe: !hadPotentialSideEffects, hadPotentialSideEffects },
          }),
          markOwnedTranscriptRetry,
          prepareCurrentTranscriptRetry,
          prepareCompactedTranscriptRetry,
        };

        await expect(recoverEmbeddedRunOverflow(recovery)).resolves.toEqual({ action: "retry" });
        input.state.observeContextAccounting({
          kind: "model",
          contextTokens: 20,
          successful: false,
        });
        await expect(recoverEmbeddedRunOverflow(recovery)).resolves.toMatchObject({
          action: "surface",
          kind: "context_overflow",
        });
        expect(markOwnedTranscriptRetry).toHaveBeenCalledOnce();
        expect(prepareCurrentTranscriptRetry).toHaveBeenCalledTimes(
          hadPotentialSideEffects ? 1 : 0,
        );
        expect(prepareCompactedTranscriptRetry).toHaveBeenCalledTimes(
          hadPotentialSideEffects ? 0 : 1,
        );

        input.state.observeContextAccounting({
          kind: "model",
          contextTokens: 20,
          successful: true,
        });
        await expect(recoverEmbeddedRunOverflow(recovery)).resolves.toEqual({ action: "retry" });
        expect(markOwnedTranscriptRetry).toHaveBeenCalledTimes(2);
        expect(compact).not.toHaveBeenCalled();
      },
    );
  },
);

it("surfaces overflow after empty compaction without clearing the prior estimate", async () => {
  const manager = SessionManager.inMemory("/tmp/workspace");
  await manager.appendMessageAsync({
    role: "user",
    content: "Active fixture request",
    timestamp: 1,
  });
  const before = structuredClone(manager.getPersistedEntries());
  await withRecovery(manager, "run-empty-compaction", async (input) => {
    input.state.lastCompactionTokensAfter = 80_000;
    const compact = vi.fn(async () => ({
      ok: true,
      compacted: false,
      reason: "no real conversation messages",
    }));
    input.contextEngine.compact = compact;
    const markOwnedTranscriptRetry = vi.fn();
    const prepareCurrentTranscriptRetry = vi.fn();
    const prepareCompactedTranscriptRetry = vi.fn(async () => {});

    await expect(
      recoverEmbeddedRunOverflow({
        ...input,
        attempt: makeAttemptResult({
          replayMetadata: { replaySafe: true, hadPotentialSideEffects: false },
        }),
        markOwnedTranscriptRetry,
        prepareCurrentTranscriptRetry,
        prepareCompactedTranscriptRetry,
      }),
    ).resolves.toMatchObject({ action: "surface", kind: "context_overflow" });

    expect(compact).toHaveBeenCalledOnce();
    expect(markOwnedTranscriptRetry).not.toHaveBeenCalled();
    expect(prepareCurrentTranscriptRetry).not.toHaveBeenCalled();
    expect(prepareCompactedTranscriptRetry).not.toHaveBeenCalled();
    expect(input.state.lastCompactionTokensAfter).toBe(80_000);
    expect(manager.getPersistedEntries()).toEqual(before);
  });
});

describe("engine-requested compaction", () => {
  it("calls the engine's compact for budget; one that compacts nothing declines later requests", async () => {
    const runId = "run-engine-request";
    await withRecovery(SessionManager.inMemory("/tmp/workspace"), runId, async (input) => {
      try {
        const compact = vi
          .fn<ContextEngine["compact"]>()
          .mockResolvedValueOnce({
            ok: true,
            compacted: true,
            result: { summary: "done", tokensBefore: 20_000, tokensAfter: 2_000 },
          })
          .mockResolvedValueOnce({ ok: true, compacted: false, reason: "nothing to compact" });
        input.contextEngine.compact = compact;
        const recovery = { ...input, attempt: makeAttemptResult({}) };

        await compactForEngineRequest(recovery);
        expect(compact).toHaveBeenCalledWith(
          expect.objectContaining({
            force: true,
            reason: "budget",
            runtimeContext: expect.objectContaining({ trigger: "budget" }),
          }),
        );
        expect(input.state.autoCompactionCount).toBe(1);
        expect(isEngineCompactionDeclined(runId)).toBe(false);

        await compactForEngineRequest(recovery);
        expect(compact).toHaveBeenCalledTimes(2);
        expect(isEngineCompactionDeclined(runId)).toBe(true);
      } finally {
        clearBoundaryMaintenance(runId);
      }
    });
  });
});
