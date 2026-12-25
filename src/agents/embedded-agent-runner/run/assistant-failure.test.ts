import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Context } from "../../../../packages/ai/src/types.js";
import { projectProviderError } from "../../../../packages/ai/src/utils/provider-error.js";
import {
  awaitGateBeforeSettlement,
  nextEventLoopTurn,
  withinTest,
} from "../../../../test/helpers/promise.js";
import {
  buildExternalRunFailureReply,
  resolveReplyFailureSummary,
} from "../../../auto-reply/reply/agent-runner-failure-reply.js";
import type { OpenClawConfig } from "../../../config/types.openclaw.js";
import { formatErrorMessage } from "../../../infra/errors.js";
import {
  type AssistantMessage,
  PROVIDER_FAILURE_WITH_OUTPUT_ERROR_CODE,
  PROVIDER_POST_DISPATCH_AMBIGUITY_ERROR_CODE,
} from "../../../llm/types.js";
import type { OpenClawPluginDefinition } from "../../../plugins/types.js";
import { buildRealtimeVoiceAgentErrorProviderResult } from "../../../talk/agent-run-control.js";
import { loadBundledPluginFacade } from "../../../test-utils/bundled-plugin-public-surface.js";
import { withEnvAsync } from "../../../test-utils/env.js";
import { createCapturedPluginRegistration } from "../../../test-utils/plugin-registration.js";
import {
  buildAgentRunTerminalOutcomeFromLifecycleEvent,
  type AgentRunAttemptTerminal,
} from "../../agent-run-terminal-outcome.js";
import { createApiKeyCredential } from "../../auth-profiles/credential-fixtures.test-support.js";
import { classifyAssistantFailoverReason } from "../../embedded-agent-helpers/assistant-message-failures.js";
import { FailoverError } from "../../failover-error.js";
import { resolveReplyFailoverFacts } from "../../failover/request-error-facts.js";
import {
  AUTH_INVALID_TOKEN_USER_TEXT,
  formatBillingErrorMessage,
} from "../../failover/user-copy.js";
import { runWithModelFallback } from "../../model-fallback-runner.js";
import { resolveAgentRunErrorLifecycleFields } from "../../run-termination.js";
import {
  buildEmbeddedRunnerAssistant,
  createMockUsage,
  makeEmbeddedRunnerAttempt,
} from "../../test-helpers/embedded-agent-runner-e2e-fixtures.js";
import { createModelFallbackConfig } from "../../test-helpers/model-fallback-config-fixture.js";
import { makeProviderModelFixture } from "../../test-helpers/provider-model-fixture.js";
import { log } from "../logger.js";
import { handleEmbeddedAssistantFailure } from "./assistant-failure.js";
import {
  makeAssistantFailureInput,
  type AssistantFailureInput,
} from "./assistant-failure.test-support.js";
import { resolveAuthProfileFailureReason } from "./auth-profile-failure-policy.js";
import { resolveEmbeddedRunAttemptTerminalState } from "./terminal-outcome.js";

const providerRuntimeMocks = vi.hoisted(() => ({
  classifyProviderFailoverSignalWithPlugin: vi.fn(),
}));

vi.mock("../../../plugins/provider-failover.js", () => providerRuntimeMocks);

const CREDENTIAL_FILE_ENOENT_MESSAGE =
  "ENOENT: no such file or directory, open '/home/operator/.claude/.credentials.json'";
const INCOMPLETE_TERMINAL_STREAM_MESSAGE = "Bedrock stream ended before messageStop";

function makeExhaustedCredentialFailureInput() {
  const assistant = buildEmbeddedRunnerAssistant({
    provider: "anthropic",
    model: "mock-1",
    stopReason: "error",
    errorMessage: CREDENTIAL_FILE_ENOENT_MESSAGE,
  });
  const input = makeAssistantFailureInput(assistant);
  Object.assign(input.runInput.runParams, {
    sessionId: "session:credential-enoent",
    runId: "run:credential-enoent",
  });
  input.runInput.agentDir = "/tmp/openclaw-assistant-failure-test";
  input.preparedRuntime.attemptedThinking = new Set(["off"]);
  input.preparedRuntime.attemptAuthProfileStore = {
    version: 1,
    profiles: {
      "anthropic:p1": createApiKeyCredential("anthropic", "test-key"),
    },
  };
  input.runtime.thinkLevel = "off";
  input.runtime.lastProfileId = "anthropic:p1";
  input.getThinkLevel = () => "off";
  input.emptyErrorRetries = 3;
  input.failover.advanceAuthProfile = vi.fn(async () => true);
  input.failover.overloadProfileRotationLimit = 1;
  input.suspensionSessionId = "session:credential-enoent";
  return {
    input,
    advanceAuthProfile: input.failover.advanceAuthProfile,
    maybeMarkAuthProfileFailure: input.failover.maybeMarkAuthProfileFailure,
    traceAttempts: input.traceAttempts,
  };
}

function setAttempt(
  input: AssistantFailureInput,
  assistant: AssistantMessage,
  overrides: Parameters<typeof makeEmbeddedRunnerAttempt>[0] = {
    currentAttemptReplayMetadata: { hadPotentialSideEffects: false, replaySafe: true },
  },
) {
  const attempt = makeEmbeddedRunnerAttempt({
    lastAssistant: assistant,
    currentAttemptAssistant: assistant,
    ...overrides,
  });
  Object.assign(input.normalizedAttempt, {
    attempt,
    attemptAssistant: assistant,
    currentAttemptAssistant: assistant,
    terminalState: resolveEmbeddedRunAttemptTerminalState({ attempt, assistant }),
  });
}

function makeToolRejectionInput(model: string) {
  const fixture = makeExhaustedCredentialFailureInput();
  setAttempt(
    fixture.input,
    buildEmbeddedRunnerAssistant({
      api: "anthropic-messages",
      provider: "anthropic",
      model,
      stopReason: "error",
      errorMessage: "Provider completed tool call with malformed JSON arguments",
      content: [],
      usage: createMockUsage(640, 1329),
    }),
  );
  return fixture;
}

function expectNoRecovery(fixture: ReturnType<typeof makeExhaustedCredentialFailureInput>) {
  expect(fixture.input.preparedRuntime.maybeRefreshRuntimeAuthForAuthError).not.toHaveBeenCalled();
  expect(fixture.advanceAuthProfile).not.toHaveBeenCalled();
  expect(fixture.traceAttempts).toEqual([]);
}

function setRuntimeModel(input: AssistantFailureInput, provider: string, model: string) {
  input.preparedRuntime.provider = provider;
  input.preparedRuntime.modelId = model;
  input.preparedRuntime.model.id = model;
  input.normalizedAttempt.activeErrorContext = { provider, model };
}

function makeIdleTimeoutFailureInput(options?: { replaySafe?: boolean }) {
  const fixture = makeExhaustedCredentialFailureInput();
  const replaySafe = options?.replaySafe === true;
  const assistant = buildEmbeddedRunnerAssistant({
    provider: "anthropic",
    model: "mock-1",
    stopReason: "aborted",
  });
  const replayMetadata = {
    hadPotentialSideEffects: !replaySafe,
    replaySafe,
  };
  setAttempt(fixture.input, assistant, {
    terminal: { kind: "timeout", phase: "prompt", source: "idle" },
    toolMetas: replaySafe ? [] : [{ toolName: "write", replaySafe: false }],
    replayMetadata,
    currentAttemptReplayMetadata: replayMetadata,
  });
  fixture.input.emptyErrorRetries = 0;
  fixture.input.preparedRuntime.maybeRefreshRuntimeAuthForAuthError = vi.fn(async () => true);
  return fixture;
}

function makeTerminalStreamFailureInput(assistant: AssistantMessage) {
  const fixture = makeExhaustedCredentialFailureInput();
  const assistantText = assistant.content.find((part) => part.type === "text")?.text;
  setAttempt(fixture.input, assistant, {
    assistantTexts: assistantText ? [assistantText] : [],
    currentAttemptReplayMetadata: { hadPotentialSideEffects: false, replaySafe: true },
  });
  setRuntimeModel(fixture.input, assistant.provider, assistant.model);
  fixture.input.runtime.lastProfileId = undefined;
  fixture.input.emptyErrorRetries = 0;
  fixture.input.failover.advanceAuthProfile = vi.fn(async () => false);
  return fixture;
}

async function streamIncompleteMistralResponseOverLoopback() {
  const { streamMistral } = await import("../../../../packages/ai/src/providers/mistral.js");
  const partialText = "Safe partial answer";
  const server = http.createServer((request, response) => {
    request.resume();
    response.writeHead(200, { "content-type": "text/event-stream" });
    response.end(
      `data: ${JSON.stringify({
        id: "terminal-stream-recovery-proof",
        object: "chat.completion.chunk",
        created: 1,
        model: "mistral-large-latest",
        choices: [{ index: 0, delta: { content: partialText }, finish_reason: null }],
        usage: { prompt_tokens: 5, completion_tokens: 3, total_tokens: 8 },
      })}\n\n`,
    );
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const { port } = server.address() as AddressInfo;
  const model = makeProviderModelFixture<"mistral-conversations">({
    id: "mistral-large-latest",
    name: "Mistral terminal recovery proof",
    api: "mistral-conversations",
    provider: "mistral",
    baseUrl: `http://127.0.0.1:${port}`,
    contextWindow: 128_000,
    maxTokens: 8192,
  });
  const context = {
    messages: [{ role: "user", content: "Inspect only", timestamp: 1 }],
  } satisfies Context;

  try {
    const stream = streamMistral(model, context, { apiKey: "redacted-fixture-token" });
    for await (const event of stream) {
      void event;
    }
    return { assistant: await stream.result(), partialText };
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
    });
  }
}

describe("handleEmbeddedAssistantFailure", () => {
  it.each([
    "404 model not found",
    "404 model_not_found",
    "model-not-found",
    "unknown model: mock-1",
    "models/gemini-missing is not found for API version v1beta",
    "mock-1 was retired at 2026-09-25 00:00:00 -0700 PDT (ref: synthetic-retirement)",
    "No endpoints found for synthetic/missing",
    "The model mock-1 has been deprecated.",
  ])("advances to the fallback model without rotating credentials for %s", async (errorMessage) => {
    const fixture = makeExhaustedCredentialFailureInput();
    setAttempt(fixture.input, buildEmbeddedRunnerAssistant({ stopReason: "error", errorMessage }));
    const requests: string[] = [];
    let profile = 0;
    fixture.input.failover.advanceAuthProfile = vi.fn(async () => ++profile < 3);
    const result = await runWithModelFallback({
      cfg: createModelFallbackConfig("anthropic/mock-1", ["google/mock-2"]),
      provider: "anthropic",
      model: "mock-1",
      sessionId: `session:missing-${errorMessage}`,
      skipAuthProfileRuntime: true,
      run: async (provider, model) => {
        if (provider === "anthropic") {
          for (;;) {
            requests.push(`${provider}/${model}/profile-${profile}`);
            await handleEmbeddedAssistantFailure(fixture.input);
          }
        }
        requests.push(`${provider}/${model}`);
        return "fallback complete";
      },
    });
    expect(result.result).toBe("fallback complete");
    expect(requests).toEqual(["anthropic/mock-1/profile-0", "google/mock-2"]);
    expect(fixture.input.failover.advanceAuthProfile).not.toHaveBeenCalled();
    expect(fixture.maybeMarkAuthProfileFailure).not.toHaveBeenCalled();
  });

  it.each([
    "401 unauthorized",
    "429 quota exceeded",
    "The model does not exist or you do not have access",
    "model not found for this plan",
    "404 page not found",
    "not_found_error",
    "HTTP 400 not_found_error: model: mock-1 (request_id: synthetic)",
    "unknown model: permission denied",
  ])("retains profile recovery for %s", async (errorMessage) => {
    const fixture = makeExhaustedCredentialFailureInput();
    setAttempt(fixture.input, buildEmbeddedRunnerAssistant({ stopReason: "error", errorMessage }));
    await expect(handleEmbeddedAssistantFailure(fixture.input)).resolves.toMatchObject({
      action: "retry",
    });
    expect(fixture.advanceAuthProfile).toHaveBeenCalledOnce();
  });

  it("surfaces a missing model without rotating when no fallback is configured", async () => {
    const fixture = makeExhaustedCredentialFailureInput();
    fixture.input.runInput.fallbackConfigured = false;
    setAttempt(
      fixture.input,
      buildEmbeddedRunnerAssistant({ stopReason: "error", errorMessage: "unknown model: mock-1" }),
    );
    await expect(handleEmbeddedAssistantFailure(fixture.input)).rejects.toMatchObject({
      reason: "model_not_found",
    });
    expect(fixture.advanceAuthProfile).not.toHaveBeenCalled();
    expect(fixture.maybeMarkAuthProfileFailure).not.toHaveBeenCalled();
  });

  it("shows a refused local Ollama as not responding in the reply", async () => {
    const input = makeAssistantFailureInput(
      {
        provider: "ollama",
        model: "local-test",
        content: [],
        errorMessage: "connect ECONNREFUSED",
        errorCode: "ECONNREFUSED",
        errorType: "local_daemon_connection_refused",
      },
      { fallbackConfigured: false },
    );
    input.providerOwner = {
      id: "ollama",
      classifyFailoverReason: (error) =>
        error.errorType === "local_daemon_connection_refused" ? "route_unavailable" : undefined,
    };
    const error = await runWithModelFallback({
      cfg: {},
      provider: "ollama",
      model: "local-test",
      skipAuthProfileRuntime: true,
      run: async () => {
        await handleEmbeddedAssistantFailure(input);
        throw new Error("expected the refused route to surface");
      },
    }).catch((err: unknown) => err);
    const message = formatErrorMessage(error);
    const failoverFacts = resolveReplyFailoverFacts(error, message);
    expect(
      buildExternalRunFailureReply(
        { message, error },
        {
          failoverFacts,
          failureSummary: resolveReplyFailureSummary({ error, message, facts: failoverFacts }),
        },
      ).text,
    ).toBe("Ollama isn’t responding. Check that it’s running.");
  });

  it.each(["none", "succeeds", "fails"] as const)(
    "surfaces model memory failure or falls back without rotating or cooling credentials (fallback=%s)",
    async (fallback) => {
      const fallbackConfigured = fallback !== "none";
      const input = makeAssistantFailureInput(
        {
          provider: "ollama",
          model: "local-test",
          content: [],
          errorMessage: "500 Internal Server Error",
          errorBody: JSON.stringify({
            error: "model requires more system memory (10.2 GiB) than is available (5.1 GiB)",
            private: "PRIVATE_MEMORY_CANARY",
          }),
        },
        { fallbackConfigured, profileId: "ollama:primary" },
      );
      // Exercise the real credential-health policy, not the fixture's null stub.
      input.failover.resolveAuthProfileFailureReason = (failoverReason, options) =>
        resolveAuthProfileFailureReason({ failoverReason, ...options });
      input.failover.advanceAuthProfile = vi.fn(async () => true);
      const candidates: string[] = [];
      const result = await runWithModelFallback({
        cfg: {},
        provider: "ollama",
        model: "local-test",
        fallbacksOverride: fallbackConfigured ? ["fallback/small"] : [],
        skipAuthProfileRuntime: true,
        run: async (provider, model) => {
          candidates.push(`${provider}/${model}`);
          if (provider === "fallback") {
            if (fallback === "fails") {
              throw new FailoverError("503 FALLBACK_RAW_CANARY", {
                provider,
                model,
                reason: "server_error",
                status: 503,
                userMessage: "FALLBACK_COPY_CANARY",
                providerAuthoredUserMessage: true,
              });
            }
            return "Fallback answered";
          }
          await handleEmbeddedAssistantFailure(input);
          throw new Error("Expected memory failure to leave the current model immediately");
        },
      }).catch((error: unknown) => error);
      expect(input.failover.advanceAuthProfile).not.toHaveBeenCalled();
      expect(input.failover.maybeMarkAuthProfileFailure).not.toHaveBeenCalled();
      expect(candidates).toEqual(
        fallbackConfigured ? ["ollama/local-test", "fallback/small"] : ["ollama/local-test"],
      );
      if (fallback === "succeeds") {
        expect(result).toMatchObject({
          outcome: "completed",
          provider: "fallback",
          model: "small",
          result: "Fallback answered",
        });
        return;
      }
      expect(result).toBeInstanceOf(FailoverError);
      if (!(result instanceof FailoverError)) {
        throw new Error("Expected a classified failure");
      }
      expect(result.reason).toBe(fallback === "fails" ? "server_error" : "route_unavailable");
      const reply = buildExternalRunFailureReply({ message: result.message, error: result });
      expect(reply.text).toContain("ran out of memory");
      expect(reply.text).toContain("smaller model");
      expect(reply.text).not.toMatch(/10\.2|5\.1|CANARY|Internal Server Error/);
    },
  );

  it("surfaces storage failure without replaying the run or rotating credentials", async () => {
    const fixture = makeExhaustedCredentialFailureInput();
    fixture.input.normalizedAttempt.attemptAssistant = buildEmbeddedRunnerAssistant({
      provider: "mock",
      model: "model",
      stopReason: "error",
      errorMessage: "database is locked",
    });
    fixture.input.emptyErrorRetries = 0;
    expect(await handleEmbeddedAssistantFailure(fixture.input)).toMatchObject({
      action: "proceed",
      assistantProfileFailureReason: null,
      emptyErrorRetries: 0,
      authRetryPending: false,
      lastRetryFailoverReason: null,
    });
    expect(
      fixture.input.preparedRuntime.maybeRefreshRuntimeAuthForAuthError,
    ).not.toHaveBeenCalled();
    expect(fixture.advanceAuthProfile).not.toHaveBeenCalled();
    expect(fixture.maybeMarkAuthProfileFailure).not.toHaveBeenCalled();
    expect(fixture.traceAttempts).toEqual([]);
  });
  beforeEach(() => {
    providerRuntimeMocks.classifyProviderFailoverSignalWithPlugin.mockReset();
  });

  it.each(["auth", "auth_permanent"] as const)(
    "carries %s profile failures into terminal resolution",
    async (reason) => {
      const fixture = makeExhaustedCredentialFailureInput();
      fixture.input.normalizedAttempt.attemptAssistant.provider = "openai";
      fixture.input.normalizedAttempt.attemptAssistant.model = "gpt-5.6-luna";
      fixture.input.normalizedAttempt.attemptAssistant.errorMessage = undefined;
      setRuntimeModel(fixture.input, "openai", "gpt-5.6-luna");
      fixture.input.runInput.fallbackConfigured = false;
      fixture.input.runtime.lastProfileId = undefined;
      fixture.input.failover.resolveAuthProfileFailureReason = vi.fn(() => reason);
      const outcome = await handleEmbeddedAssistantFailure(fixture.input);

      expect(outcome).toMatchObject({
        action: "proceed",
        assistantProfileFailureReason: reason,
      });
    },
  );

  it("does not renew a provider-declared permanent auth refusal", async () => {
    const fixture = makeExhaustedCredentialFailureInput();
    const assistant = buildEmbeddedRunnerAssistant({
      provider: "fixture",
      model: "fixture-model",
      stopReason: "error",
      errorMessage: "HTTP 403: OAuth client is not authorized",
      errorCode: "fixture_client_disabled",
    });
    setAttempt(fixture.input, assistant);
    setRuntimeModel(fixture.input, "fixture", "fixture-model");
    fixture.input.runInput.fallbackConfigured = false;
    fixture.input.runtime.lastProfileId = undefined;
    fixture.input.providerOwner = {
      id: "fixture",
      classifyFailoverReason: ({ code }) =>
        code === "fixture_client_disabled" ? "auth_permanent" : undefined,
    };
    fixture.input.preparedRuntime.maybeRefreshRuntimeAuthForAuthError = vi.fn(async () => true);

    const outcome = await handleEmbeddedAssistantFailure(fixture.input);

    expect(outcome).toMatchObject({ authRetryPending: false });
    expect(
      fixture.input.preparedRuntime.maybeRefreshRuntimeAuthForAuthError,
    ).not.toHaveBeenCalled();
  });

  it("uses prepared OpenRouter ownership for custom-provider billing failures", async () => {
    const fixture = makeExhaustedCredentialFailureInput();
    const provider = "custom-openrouter";
    const modelId = "anthropic/claude-sonnet-4";
    const errorMessage = "HTTP 403: API key budget limit exceeded";
    const assistant = buildEmbeddedRunnerAssistant({
      provider,
      model: modelId,
      stopReason: "error",
      errorMessage,
    });
    fixture.input.normalizedAttempt.attemptAssistant = assistant;
    fixture.input.normalizedAttempt.currentAttemptAssistant = assistant;
    setRuntimeModel(fixture.input, provider, modelId);
    fixture.input.runtime.lastProfileId = undefined;
    fixture.input.providerOwner = {
      id: "openrouter",
      classifyFailoverReason: ({ errorMessage: classifiedError }) =>
        classifiedError === errorMessage ? "billing" : undefined,
    };
    fixture.input.failover.resolveAuthProfileFailureReason = vi.fn((reason) =>
      reason === "billing" ? "billing" : null,
    );
    const outcome = await handleEmbeddedAssistantFailure(fixture.input);

    expect(outcome).toMatchObject({
      action: "retry",
      lastRetryFailoverReason: "billing",
    });
    expect(fixture.traceAttempts).toEqual([
      {
        provider,
        model: modelId,
        result: "rotate_profile",
        reason: "billing",
        stage: "assistant",
      },
    ]);
  });

  it("uses the prepared OpenAI owner for structured Responses failures", async () => {
    const fixture = makeExhaustedCredentialFailureInput();
    const assistant = buildEmbeddedRunnerAssistant({
      provider: "openai",
      model: "gpt-5.6-luna",
      stopReason: "error",
      errorMessage: "server_error: provider failed",
      errorCode: "server_error",
    });
    setAttempt(fixture.input, assistant, {});
    setRuntimeModel(fixture.input, "openai", "gpt-5.6-luna");
    fixture.input.providerOwner = {
      id: "openai",
      classifyFailoverReason: ({ code }) =>
        code?.toUpperCase() === "SERVER_ERROR" ? "server_error" : undefined,
    };

    fixture.input.runtime.lastProfileId = undefined;
    fixture.input.failover.advanceAuthProfile = vi.fn(async () => false);

    await expect(handleEmbeddedAssistantFailure(fixture.input)).rejects.toMatchObject({
      reason: "server_error",
      status: 500,
    });
  });

  it.each([PROVIDER_FAILURE_WITH_OUTPUT_ERROR_CODE, PROVIDER_POST_DISPATCH_AMBIGUITY_ERROR_CODE])(
    "does not rotate profiles or models after replay-unsafe failure %s",
    async (errorCode) => {
      const fixture = makeExhaustedCredentialFailureInput();
      fixture.input.emptyErrorRetries = 0;
      fixture.input.normalizedAttempt.attemptAssistant.errorCode = errorCode;
      fixture.input.normalizedAttempt.attemptAssistant.errorMessage = "reasoning is required";
      fixture.input.failover.resolveAuthProfileFailureReason = vi.fn(() => "timeout" as const);

      const outcome = await handleEmbeddedAssistantFailure(fixture.input);

      expect(outcome).toMatchObject({ action: "proceed", assistantProfileFailureReason: null });
      expect(fixture.advanceAuthProfile).not.toHaveBeenCalled();
      expect(fixture.maybeMarkAuthProfileFailure).not.toHaveBeenCalled();
      expect(fixture.traceAttempts).toEqual([]);
    },
  );

  it("recovers a real loopback Mistral partial EOF through embedded model fallback", async () => {
    const { assistant, partialText } = await streamIncompleteMistralResponseOverLoopback();
    const classification = classifyAssistantFailoverReason(assistant);
    const config = createModelFallbackConfig("mistral/mistral-large-latest", [
      "google/mock-2",
    ]) satisfies OpenClawConfig;
    const calls: string[] = [];
    let embeddedFailure: { reason: string; rawError?: string } | undefined;
    let embeddedTrace: AssistantFailureInput["traceAttempts"] = [];

    const result = await runWithModelFallback({
      cfg: config,
      provider: "mistral",
      model: "mistral-large-latest",
      sessionId: "session:mistral-terminal-recovery-proof",
      skipAuthProfileRuntime: true,
      run: async (provider, model) => {
        calls.push(`${provider}/${model}`);
        if (provider === "mistral") {
          const fixture = makeTerminalStreamFailureInput(assistant);
          embeddedTrace = fixture.traceAttempts;
          try {
            await handleEmbeddedAssistantFailure(fixture.input);
          } catch (error) {
            if (error instanceof FailoverError) {
              embeddedFailure = { reason: error.reason, rawError: error.rawError };
            }
            throw error;
          }
        }
        return "fallback complete";
      },
    });

    expect(assistant).toMatchObject({
      stopReason: "error",
      errorMessage: "Mistral stream ended without a terminal finish reason",
    });
    expect(assistant.content).toContainEqual({ type: "text", text: partialText });
    expect(classification).toBe("timeout");
    expect(embeddedFailure).toEqual({
      reason: "timeout",
      rawError: "Mistral stream ended without a terminal finish reason",
    });
    expect(embeddedTrace).toEqual([
      {
        provider: "mistral",
        model: "mistral-large-latest",
        result: "timeout",
        reason: "timeout",
        stage: "assistant",
        status: 408,
      },
    ]);
    expect(calls).toEqual(["mistral/mistral-large-latest", "google/mock-2"]);
    expect(result.result).toBe("fallback complete");
    expect(result.result).not.toContain(partialText);
  });

  it("closes every failover retry after an idle timeout commits a write", async () => {
    const fixture = makeIdleTimeoutFailureInput();

    const outcome = await handleEmbeddedAssistantFailure(fixture.input);

    expect(outcome.action).toBe("proceed");
    expectNoRecovery(fixture);
  });

  it.each([
    ["prompt", false, { timeoutPhase: "provider", providerStarted: false }],
    ["compaction", true, { providerStarted: true }],
  ] as const)(
    "preserves canonical provider-start attribution through %s idle-timeout fallback",
    async (phase, providerStarted, expectedTimeout) => {
      const fixture = makeIdleTimeoutFailureInput({ replaySafe: true });
      fixture.input.normalizedAttempt.attempt.terminal = { kind: "timeout", phase, source: "idle" };
      fixture.input.normalizedAttempt.attempt.promptTimeoutOutcome = { providerStarted };
      fixture.input.normalizedAttempt.terminalState = resolveEmbeddedRunAttemptTerminalState({
        attempt: fixture.input.normalizedAttempt.attempt,
        assistant: fixture.input.normalizedAttempt.currentAttemptAssistant,
      });
      fixture.input.preparedRuntime.maybeRefreshRuntimeAuthForAuthError = vi.fn(async () => false);
      fixture.input.failover.advanceAuthProfile = vi.fn(async () => false);

      expect(fixture.input.normalizedAttempt.terminalState.outcome).toMatchObject({
        status: "timeout",
        reason: "hard_timeout",
        ...expectedTimeout,
      });

      const failure = await handleEmbeddedAssistantFailure(fixture.input).catch(
        (error: unknown) => error,
      );

      expect(failure).toBeInstanceOf(FailoverError);
      expect(fixture.input.failover.advanceAuthProfile).toHaveBeenCalledOnce();
      const lifecycleFields = resolveAgentRunErrorLifecycleFields(failure, undefined);
      expect(lifecycleFields).toEqual({ stopReason: "timeout", ...expectedTimeout });
      expect(
        buildAgentRunTerminalOutcomeFromLifecycleEvent({
          phase: "error",
          data: lifecycleFields,
        }).reason,
      ).toBe("hard_timeout");
    },
  );

  it.each(["HTTP 429 Too Many Requests", INCOMPLETE_TERMINAL_STREAM_MESSAGE])(
    "does not route a caller timeout with %s through failover",
    async (errorMessage) => {
      const fixture = makeExhaustedCredentialFailureInput();
      const assistant = buildEmbeddedRunnerAssistant({
        stopReason: "error",
        errorMessage,
      });
      setAttempt(fixture.input, assistant, {
        terminal: { kind: "timeout", phase: "prompt", source: "external" },
        currentAttemptReplayMetadata: { hadPotentialSideEffects: false, replaySafe: true },
      });
      fixture.input.emptyErrorRetries = 0;
      fixture.input.preparedRuntime.maybeRefreshRuntimeAuthForAuthError = vi.fn(async () => true);

      const outcome = await handleEmbeddedAssistantFailure(fixture.input);

      expect(outcome.action).toBe("proceed");
      expectNoRecovery(fixture);
    },
  );

  it("retries a replay-safe reasoning-only assistant error before failover", async () => {
    const fixture = makeExhaustedCredentialFailureInput();
    const assistant = buildEmbeddedRunnerAssistant({
      provider: "openai",
      model: "gpt-5.6-luna",
      stopReason: "error",
      errorMessage: "provider failed after emitting reasoning",
      content: [
        {
          type: "thinking",
          thinking: "internal reasoning",
          thinkingSignature: JSON.stringify({ id: "rs_error_turn", type: "reasoning" }),
        },
      ],
    });
    setAttempt(fixture.input, assistant);
    fixture.input.emptyErrorRetries = 0;
    fixture.input.preparedRuntime.maybeRefreshRuntimeAuthForAuthError = vi.fn(async () => true);

    const outcome = await handleEmbeddedAssistantFailure(fixture.input);

    expect(outcome).toMatchObject({
      action: "retry",
      emptyErrorRetries: 1,
    });
    expectNoRecovery(fixture);
  });

  it("retries a blank runtime failure and advances to fallback when its budget is spent", async () => {
    const fixture = makeExhaustedCredentialFailureInput();
    const assistant = buildEmbeddedRunnerAssistant({
      api: "github-copilot",
      provider: "anthropic",
      model: "mock-1",
      stopReason: "error",
      errorMessage: "No API provider registered for api: github-copilot",
      content: [{ type: "text", text: "" }],
      usage: createMockUsage(0, 0),
    });
    setAttempt(fixture.input, assistant);
    fixture.input.emptyErrorRetries = 0;

    await expect(handleEmbeddedAssistantFailure(fixture.input)).resolves.toMatchObject({
      action: "retry",
      emptyErrorRetries: 1,
    });

    fixture.input.emptyErrorRetries = 3;
    await expect(handleEmbeddedAssistantFailure(fixture.input)).rejects.toMatchObject({
      reason: "unknown",
      provider: "anthropic",
      model: "mock-1",
      rawError: assistant.errorMessage,
    });
    expect(fixture.advanceAuthProfile).not.toHaveBeenCalled();
  });

  it.each([
    ["retries discarded content", 0, true, "claude-opus-5", true],
    ["surfaces the exhausted rejection", 3, false, "claude-opus-5", true],
    ["falls back after exhausting retries", 3, true, "mock-1", false],
  ] as const)(
    "%s for a pre-dispatch tool-call rejection",
    async (_name, retries, fallback, model, refresh) => {
      const fixture = makeToolRejectionInput(model);
      fixture.input.emptyErrorRetries = retries;
      fixture.input.runInput.fallbackConfigured = fallback;
      if (refresh) {
        fixture.input.preparedRuntime.maybeRefreshRuntimeAuthForAuthError = vi.fn(async () => true);
      }
      if (retries === 0) {
        expect(await handleEmbeddedAssistantFailure(fixture.input)).toMatchObject({
          action: "retry",
          emptyErrorRetries: 1,
        });
        expectNoRecovery(fixture);
      } else if (!fallback) {
        expect(await handleEmbeddedAssistantFailure(fixture.input)).toMatchObject({
          action: "proceed",
          emptyErrorRetries: 3,
        });
      } else {
        await expect(handleEmbeddedAssistantFailure(fixture.input)).rejects.toMatchObject({
          reason: "unknown",
          provider: "anthropic",
          model: "mock-1",
          rawError: "Provider completed tool call with malformed JSON arguments",
        });
        expect(fixture.advanceAuthProfile).not.toHaveBeenCalled();
        expect(fixture.traceAttempts).toEqual([
          {
            provider: "anthropic",
            model: "mock-1",
            result: "fallback_model",
            reason: "unknown",
            stage: "assistant",
          },
        ]);
      }
    },
  );

  it("does not cache an exact credential-file failure from a fallback candidate", async () => {
    await withEnvAsync({ OPENCLAW_FALLBACK_SKIP_TTL_MS: "60000" }, async () => {
      const config = createModelFallbackConfig("openai/mock-0", [
        "anthropic/mock-1",
        "groq/mock-2",
      ]) satisfies OpenClawConfig;
      const calls: string[] = [];
      const run = async (provider: string, model: string) => {
        calls.push(`${provider}/${model}`);
        if (provider === "openai") {
          throw new FailoverError("primary rate limited", {
            provider,
            model,
            reason: "rate_limit",
          });
        }
        if (provider === "anthropic") {
          await handleEmbeddedAssistantFailure(makeExhaustedCredentialFailureInput().input);
        }
        return "ok";
      };

      for (let turn = 0; turn < 2; turn += 1) {
        const result = await runWithModelFallback({
          cfg: config,
          provider: "openai",
          model: "mock-0",
          sessionId: "session:credential-enoent-no-skip",
          skipAuthProfileRuntime: true,
          run,
        });
        expect(result.result).toBe("ok");
      }

      expect(calls).toEqual([
        "openai/mock-0",
        "anthropic/mock-1",
        "groq/mock-2",
        "openai/mock-0",
        "anthropic/mock-1",
        "groq/mock-2",
      ]);
    });
  });
});

describe("assistant failure fallback guards", () => {
  beforeEach(() => {
    providerRuntimeMocks.classifyProviderFailoverSignalWithPlugin.mockReset();
  });

  it.each(["Model is not cached at", "Model file is damaged or incomplete at"])(
    "surfaces llama.cpp cache repair once without empty-error retries: %s",
    async (problem) => {
      const { default: plugin } = await loadBundledPluginFacade<{
        default: OpenClawPluginDefinition;
      }>({ pluginId: "llama-cpp", artifactBasename: "index.js" });
      const { api, providers } = createCapturedPluginRegistration({ id: "llama-cpp" });
      plugin.register?.(api);
      const errorMessage =
        `${problem} /models/chat.gguf. ` +
        "Run openclaw models auth login --provider llama-cpp --method local to download and verify the model.";
      const input = makeAssistantFailureInput(
        {
          provider: "llama-cpp",
          model: "qwen3.5-4b-q4_k_m",
          content: [],
          errorMessage,
        },
        { fallbackConfigured: false },
      );
      input.providerOwner = providers.find((provider) => provider.id === "llama-cpp");
      expect(input.providerOwner).toBeDefined();
      providerRuntimeMocks.classifyProviderFailoverSignalWithPlugin.mockImplementation(
        ({ context }) => input.providerOwner?.classifyFailoverReason?.(context),
      );
      await expect(handleEmbeddedAssistantFailure(input)).rejects.toMatchObject({
        reason: "model_not_found",
        userMessage: errorMessage,
        providerAuthoredUserMessage: true,
      });
      expect(input.traceAttempts).toEqual([
        {
          provider: "llama-cpp",
          model: "qwen3.5-4b-q4_k_m",
          result: "error",
          reason: "model_not_found",
          stage: "assistant",
          status: 404,
        },
      ]);
      expect(input.preparedRuntime.maybeRefreshRuntimeAuthForAuthError).not.toHaveBeenCalled();
      expect(input.failover.maybeMarkAuthProfileFailure).not.toHaveBeenCalled();
    },
  );

  async function failureFor(input: AssistantFailureInput): Promise<FailoverError> {
    const failure: unknown = await handleEmbeddedAssistantFailure(input).catch(
      (error: unknown) => error,
    );
    expect(failure).toBeInstanceOf(FailoverError);
    if (!(failure instanceof FailoverError)) {
      throw new Error("Expected an assistant failover error");
    }
    return failure;
  }

  function waitForProfileFailureMark(
    started: Promise<void>,
    outcome: Promise<FailoverError>,
    signal: AbortSignal,
  ): Promise<void> {
    return withinTest(
      awaitGateBeforeSettlement(
        started,
        outcome,
        "Assistant failure settled before profile bookkeeping started",
      ),
      signal,
    );
  }

  it.for(["returns", "rejects"] as const)(
    "releases bookkeeping and restores the spy when the assistant failure %s early",
    async (earlyOutcome, { signal }) => {
      const started = Promise.withResolvers<void>();
      const earlyFailure = new FailoverError("Synthetic early failure", { reason: "overloaded" });
      const failure =
        earlyOutcome === "returns" ? Promise.resolve(earlyFailure) : Promise.reject(earlyFailure);
      // Observe the source even if the guard regresses and stops watching it.
      void failure.catch(() => {});
      const releaseMark = vi.fn();
      const target = { warn: () => {} };
      const originalWarn = target.warn;
      const warn = vi.spyOn(target, "warn");
      const guarded = (async () => {
        try {
          await waitForProfileFailureMark(started.promise, failure, signal);
        } finally {
          releaseMark();
          warn.mockRestore();
        }
      })();
      const outcome = guarded.then(
        () => ({ kind: "returned" as const }),
        (error: unknown) => ({ kind: "rejected" as const, error }),
      );

      try {
        const result = await Promise.race([
          outcome,
          nextEventLoopTurn().then(() => ({ kind: "pending" as const })),
        ]);
        if (result.kind !== "rejected") {
          throw new Error("The bookkeeping guard did not reject before the next event loop turn");
        }
        if (earlyOutcome === "rejects") {
          expect(result.error).toBe(earlyFailure);
        } else {
          expect(result.error).toMatchObject({
            message: "Assistant failure settled before profile bookkeeping started",
          });
        }
        expect(releaseMark).toHaveBeenCalledOnce();
        expect(target.warn).toBe(originalWarn);
      } finally {
        started.resolve();
        warn.mockRestore();
        await withinTest(outcome, signal);
      }
    },
  );

  it.each([
    { errorMessage: "Model prompt projection lost its canonical user turn" },
    { errorMessage: "Request rejected by content policy", errorType: "invalid_request_error" },
  ])("stops unchanged retries and model fallback for $errorMessage", async (fields) => {
    let attempts = 0;
    const run = vi.fn(async () => {
      const input = makeAssistantFailureInput({ ...fields, content: [] });
      for (;;) {
        attempts++;
        const outcome = await handleEmbeddedAssistantFailure(input);
        if (outcome.action !== "retry") {
          throw new Error("failure was not surfaced");
        }
        input.emptyErrorRetries = outcome.emptyErrorRetries;
      }
    });
    await expect(
      runWithModelFallback({
        cfg: undefined,
        provider: "anthropic",
        model: "test-model",
        manifestPlugins: [],
        fallbacksOverride: ["openai/fixture-next", "groq/fixture-last"],
        skipAuthProfileRuntime: true,
        run,
      }),
    ).rejects.toThrow();
    expect(run).toHaveBeenCalledOnce();
    expect(attempts).toBe(1);
  });
  describe("recorded assistant failures", () => {
    beforeEach(() => {
      vi.spyOn(log, "warn").mockImplementation(() => {});
    });
    afterEach(() => {
      vi.mocked(log.warn).mockRestore();
    });

    it("selects the replacement profile before starting asynchronous failure bookkeeping", async ({
      signal,
    }) => {
      const input = makeAssistantFailureInput(
        { errorMessage: "rate limit exceeded" },
        { profileId: "anthropic:p1" },
      );
      const events: string[] = [];
      const releaseMark = Promise.withResolvers<void>();
      const markFinished = Promise.withResolvers<void>();
      input.failover.resolveAuthProfileFailureReason = () => "rate_limit";
      input.failover.advanceAuthProfile = vi.fn(async () => {
        events.push("advance");
        return true;
      });
      input.failover.maybeMarkAuthProfileFailure = vi.fn(async () => {
        events.push("mark-start");
        await releaseMark.promise;
        events.push("mark-finish");
        markFinished.resolve();
      });

      const outcome = handleEmbeddedAssistantFailure(input).then(
        (result) => ({ result }),
        (error: unknown) => ({ error }),
      );
      try {
        expect(await withinTest(outcome, signal)).toMatchObject({
          result: { action: "retry", thinkLevel: "low" },
        });
        expect(input.traceAttempts[0]?.result).toBe("rotate_profile");
        expect(events).toEqual(["advance", "mark-start"]);
        expect(input.failover.maybeMarkAuthProfileFailure).toHaveBeenCalledWith(
          expect.objectContaining({
            profileId: "anthropic:p1",
            reason: "rate_limit",
            modelId: "test-model",
          }),
        );
      } finally {
        releaseMark.resolve();
        await withinTest(outcome, signal);
      }
      await withinTest(markFinished.promise, signal);
      expect(events).toEqual(["advance", "mark-start", "mark-finish"]);
    });

    it("rotates the profile after transient rate-limit recovery is exhausted", async () => {
      const input = makeAssistantFailureInput({
        errorMessage: "429 rate_limit_exceeded: too many requests per minute",
      });
      input.failover = { ...input.failover, transientRetryCount: 8 };
      input.failover.advanceAuthProfile = vi.fn(async () => true);

      expect((await handleEmbeddedAssistantFailure(input)).action).toBe("retry");
      expect(input.failover.advanceAuthProfile).toHaveBeenCalledExactlyOnceWith("rate_limit", {
        failoverProvider: "anthropic",
        failoverModel: "test-model",
        logFallbackDecision: expect.any(Function),
      });
      expect(input.traceAttempts[0]?.result).toBe("rotate_profile");
    });

    it.for([undefined, "anthropic:p1"] as const)(
      "records billing failures for profile %s before surfacing",
      async (profileId, { signal }) => {
        const input = makeAssistantFailureInput(
          { errorMessage: "credit balance is too low" },
          { profileId },
        );
        input.failover.resolveAuthProfileFailureReason = () => "billing";
        const markStarted = Promise.withResolvers<void>();
        const releaseMark = Promise.withResolvers<void>();
        input.failover.maybeMarkAuthProfileFailure = vi.fn(async () => {
          markStarted.resolve();
          await releaseMark.promise;
        });

        let settled = false;
        const handled = failureFor(input).finally(() => {
          settled = true;
        });
        try {
          await waitForProfileFailureMark(markStarted.promise, handled, signal);
          expect(settled).toBe(false);
          expect(input.traceAttempts).toEqual([]);
          expect(input.runInput.suspendForFailure).not.toHaveBeenCalled();
        } finally {
          releaseMark.resolve();
        }
        const error = await withinTest(handled, signal);
        expect(settled).toBe(true);
        expect(error).toMatchObject({ reason: "billing", status: 402 });
        expect(error.message).toBe(formatBillingErrorMessage("anthropic", "test-model"));
        expect(input.failover.maybeMarkAuthProfileFailure).toHaveBeenCalledWith(
          expect.objectContaining({ profileId, reason: "billing", modelId: "test-model" }),
        );
        expect(input.runInput.suspendForFailure).toHaveBeenCalledWith(
          expect.objectContaining({ reason: "manual" }),
        );
        expect(input.traceAttempts).toHaveLength(1);
      },
    );

    it("propagates a failed rate-limit rotation without assistant bookkeeping", async () => {
      const input = makeAssistantFailureInput({ errorMessage: "rate limit exceeded" });
      const error = new FailoverError("Rate-limit rotation exhausted", { reason: "rate_limit" });
      input.failover.resolveAuthProfileFailureReason = () => "rate_limit";
      input.failover.advanceAuthProfile = vi.fn(async () => {
        throw error;
      });

      await expect(handleEmbeddedAssistantFailure(input)).rejects.toBe(error);
      expect(input.failover.maybeMarkAuthProfileFailure).not.toHaveBeenCalled();
      expect(input.runInput.suspendForFailure).not.toHaveBeenCalled();
      expect(input.traceAttempts).toEqual([]);
    });

    it("marks a timeout rotation without inventing a failed profile", async () => {
      const input = makeAssistantFailureInput(
        { errorMessage: "request timed out" },
        { terminal: { kind: "timeout", phase: "prompt", source: "runtime" } },
      );
      input.normalizedAttempt.attempt.cloudCodeAssistFormatError = true;
      input.failover.resolveAuthProfileFailureReason = () => "timeout";
      input.failover.advanceAuthProfile = vi.fn(async () => true);

      expect((await handleEmbeddedAssistantFailure(input)).action).toBe("retry");
      expect(input.failover.maybeMarkAuthProfileFailure).toHaveBeenCalledWith(
        expect.objectContaining({ profileId: undefined, reason: "timeout", modelId: "test-model" }),
      );
      expect(log.warn).not.toHaveBeenCalledWith(expect.stringContaining("Profile "));
    });

    it.each([false, true])(
      "retains provider error details with model fallback=%s",
      async (fallbackConfigured) => {
        for (const [message, reason, status] of [
          ['  400 {"error":{"message":"credit balance is too low"}}  ', "billing", 400],
          ["500 provider returned HTTP 500", "server_error", 500],
          ["503 service unavailable", "overloaded", 503],
          ["request timed out", "timeout", 408],
          ["401 invalid api key", "auth", 401],
          ["429 rate limit exceeded", "rate_limit", 429],
          [
            '{"type":"error","error":{"type":"invalid_request_error","message":"thinking blocks cannot be modified"}}',
            "format",
            400,
          ],
        ] as const) {
          const input = makeAssistantFailureInput(
            { errorMessage: message },
            { fallbackConfigured },
          );
          const error = await failureFor(input);
          expect(error).toMatchObject({
            reason,
            status,
            rawError: message.trim(),
            provider: "anthropic",
            model: "test-model",
          });
          if (reason === "auth") {
            expect(error.message).toBe(AUTH_INVALID_TOKEN_USER_TEXT);
          } else if (reason === "rate_limit") {
            expect(error.message).toBe(
              "⚠️ The AI service needs a short break. Please try again in a few minutes.",
            );
          }
          expect(input.traceAttempts[0]?.status).toBe(status);
        }
      },
    );

    it.each([
      [{ kind: "ok" }, {}],
      [{ kind: "timeout", phase: "compaction", source: "observation" }, {}],
      [{ kind: "timeout", phase: "compaction", source: "runtime" }, { stopReason: "timeout" }],
      [
        { kind: "timeout", phase: "tool_execution", source: "runtime" },
        { stopReason: "timeout", timeoutPhase: "tool_execution" },
      ],
      [
        { kind: "timeout", phase: "prompt", source: "idle" },
        { stopReason: "timeout", timeoutPhase: "provider", providerStarted: true },
      ],
      [{ kind: "timeout", phase: "compaction", source: "idle" }, { stopReason: "timeout" }],
    ] satisfies Array<readonly [AgentRunAttemptTerminal, object]>)(
      "keeps recorded timeout facts independent of provider status: %s",
      async (terminal, expected) => {
        const input = makeAssistantFailureInput(
          { errorMessage: "500 injected provider failure" },
          { terminal },
        );
        const failure = await failureFor(input);
        expect(failure.status).toBe(500);
        expect(resolveAgentRunErrorLifecycleFields(failure, undefined)).toEqual(expected);
      },
    );

    it.each(["billing", "timeout"])(
      "ignores stale %s text on a successful assistant",
      async (error) => {
        const input = makeAssistantFailureInput({ errorMessage: error, stopReason: "stop" });
        expect((await handleEmbeddedAssistantFailure(input)).action).toBe("proceed");
        expect(input.failover.advanceAuthProfile).not.toHaveBeenCalled();
      },
    );

    it("keeps harness-owned timeout handling inside the harness", async () => {
      const input = makeAssistantFailureInput({ errorMessage: "request timed out" });
      input.runtime.pluginHarnessOwnsTransport = true;
      expect((await handleEmbeddedAssistantFailure(input)).action).toBe("proceed");
      expect(input.failover.advanceAuthProfile).not.toHaveBeenCalled();
    });

    it("surfaces provider-owned stalled streams with their owning provider", async () => {
      const input = makeAssistantFailureInput({
        provider: "opencode-go",
        errorMessage: "opencode-go stream timed out after provider-owned SSE boundary stalled",
      });
      expect(await failureFor(input)).toMatchObject({
        reason: "timeout",
        status: 408,
        provider: "opencode-go",
      });
    });
  });

  it("preserves redacted plugin copy or generic advice at the overload cap", async () => {
    for (const copy of [
      "Contact support. api_key=sk-fixture1234567890abcdefghijklmnop",
      undefined,
    ]) {
      const input = makeAssistantFailureInput({ errorMessage: "HTTP 503 overloaded" });
      input.overloadProfileRotations = 1;
      input.failover.overloadProfileRotationLimit = 1;
      input.providerOwner = { id: "fixture", formatUserFacingError: () => copy };
      const failure = await failureFor(input);
      expect(failure).toMatchObject({ reason: "overloaded", status: 503 });
      expect(input.failover.advanceAuthProfile).not.toHaveBeenCalled();
      expect(failure.message).toBe(
        "The AI service is temporarily overloaded. Please try again in a moment.",
      );
      if (copy) {
        expect(failure.userMessage).toEqual(expect.stringContaining("Contact support."));
        expect(failure.userMessage).not.toContain("sk-fixture1234567890abcdefghijklmnop");
      } else {
        expect(failure.userMessage).toBeUndefined();
      }
    }
  });
  it.for([503, 529] as const)(
    "waits for profile bookkeeping before surfacing an exhausted %s overload",
    async (status, { signal }) => {
      const errorMessage = `${status} overloaded`;
      const input = makeAssistantFailureInput({ errorMessage });
      input.overloadProfileRotations = 3;
      input.failover.resolveAuthProfileFailureReason = () => "overloaded";
      const markStarted = Promise.withResolvers<void>();
      const releaseMark = Promise.withResolvers<void>();
      input.failover.maybeMarkAuthProfileFailure = vi.fn(async () => {
        markStarted.resolve();
        await releaseMark.promise;
      });
      const warn = vi.spyOn(log, "warn").mockImplementation(() => {});
      let settled = false;
      const failure = failureFor(input).finally(() => {
        settled = true;
      });
      try {
        await waitForProfileFailureMark(markStarted.promise, failure, signal);
        expect(settled).toBe(false);
        expect(input.traceAttempts).toEqual([]);
        expect(input.failover.advanceAuthProfile).not.toHaveBeenCalled();
        releaseMark.resolve();

        expect(await withinTest(failure, signal)).toMatchObject({
          reason: "overloaded",
          status,
          rawError: errorMessage,
          message: "The AI service is temporarily overloaded. Please try again in a moment.",
        });
        expect(settled).toBe(true);
        expect(input.failover.maybeMarkAuthProfileFailure).toHaveBeenCalledOnce();
        expect(warn).toHaveBeenCalledWith(expect.stringContaining("after 4 rotations"));
        expect(input.traceAttempts).toMatchObject([
          { reason: "overloaded", status, result: "error" },
        ]);
      } finally {
        releaseMark.resolve();
        warn.mockRestore();
      }
    },
  );

  it("preserves billing failures when bookkeeping rejects=true", async () => {
    using warn = vi.spyOn(log, "warn").mockImplementation(() => {});
    const input = makeAssistantFailureInput({ errorMessage: "credit balance is too low" });
    input.failover.resolveAuthProfileFailureReason = () => "billing";
    input.failover.maybeMarkAuthProfileFailure = vi.fn(async () => {
      throw new Error("storage unavailable");
    });
    expect(await failureFor(input)).toMatchObject({ reason: "billing", status: 402 });
    expect(warn).toHaveBeenCalledWith("profile failure mark failed: Error: storage unavailable");
  });
  it.each([
    Object.assign(new Error("This operation was aborted"), { name: "AbortError" }),
    Object.assign(new Error("The operation timed out"), { name: "TimeoutError" }),
    new Error("provider connection failed"),
  ])("keeps provider $name failures visible to realtime voice", async (error) => {
    const signal = new AbortController().signal;
    const input = makeAssistantFailureInput({ errorMessage: error.message });
    Object.assign(input.normalizedAttempt.attemptAssistant, projectProviderError(error, signal));
    input.normalizedAttempt.attemptAssistant.content = [];
    input.emptyErrorRetries = 3;
    const failure = await failureFor(input);
    expect(failure.rawError).toBe(error.message);
    expect(buildRealtimeVoiceAgentErrorProviderResult(failure)).toEqual({ error: failure.message });
    expect(signal.aborted).toBe(false);
  });
});
