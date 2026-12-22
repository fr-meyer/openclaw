import { describe, expect, it } from "vitest";
import type { PluginHookRegistration } from "./hook-types.js";
import { createHookRunner, createHookRunnerWithModelRequestReceipt } from "./hooks.js";
import { createMockPluginRegistry } from "./hooks.test-helpers.js";

const event = {
  runtime: "embedded" as const,
  requestKind: "turn" as const,
  payload: { input: "source" },
  provider: "fixture",
  model: "fixture",
  messages: [],
};
describe("before_model_request", () => {
  it("awaits replacements in priority order", async () => {
    const runner = createHookRunner(
      createMockPluginRegistry([
        {
          hookName: "before_model_request",
          priority: 10,
          handler: async (input: unknown) => ({
            payload: { ...(input as typeof event).payload, input: "held" },
          }),
        },
        {
          hookName: "before_model_request",
          handler: async (input: unknown) => ({
            payload: {
              ...(input as typeof event).payload,
              observed: (input as typeof event).payload.input,
            },
          }),
        },
      ]),
    );
    expect(await runner.runBeforeModelRequest(event, {})).toEqual({
      payload: { input: "held", observed: "held" },
    });
  });
  it("does not send the original when a policy hook fails", async () => {
    const runner = createHookRunner(
      createMockPluginRegistry([
        {
          hookName: "before_model_request",
          handler: async () => {
            throw new Error("policy failed");
          },
        },
      ]),
    );
    await expect(runner.runBeforeModelRequest(event, {})).rejects.toThrow("policy failed");
  });
});

type ModelRegistration = PluginHookRegistration<"before_model_request">;

const refusal = "Required model request policy refused";
const marker = "synthetic-fixture-marker";
const original = { input: marker, toolCallId: "fixture-call", note: "keep this text" };
const saved = JSON.stringify(original);
const policyRef: Pick<ModelRegistration, "pluginId" | "registrationId" | "hookName" | "source"> = {
  pluginId: "fixture-policy",
  registrationId: "fixture-mask",
  hookName: "before_model_request",
  source: "test",
};

function fixture(handler: ModelRegistration["handler"]) {
  const registration: ModelRegistration = {
    ...policyRef,
    handler,
    conversationAccessAllowed: true,
  };
  const registry = createMockPluginRegistry([]);
  registry.typedHooks.push(registration);
  const errors: string[] = [];
  const { runner, runBeforeModelRequestWithReceipt } = createHookRunnerWithModelRequestReceipt(
    registry,
    {
      logger: {
        warn() {},
        error(message) {
          errors.push(message);
        },
      },
    },
  );
  let current = true;
  const encode = (payload: unknown) => {
    if (typeof payload !== "object" || payload === null || !("input" in payload)) {
      return undefined;
    }
    return new TextEncoder().encode(JSON.stringify(payload));
  };
  const fixtureEvent = { ...event, payload: original };
  const run = (request = fixtureEvent) =>
    runBeforeModelRequestWithReceipt(
      request,
      {},
      {
        registration,
        assertCurrent() {
          if (!current) {
            throw new Error(marker);
          }
        },
        encodeForReceipt: encode,
      },
    );
  return {
    registration,
    registry,
    runner,
    encode,
    run,
    errors,
    retire: () => {
      current = false;
    },
  };
}

describe("host-owned before_model_request receipt", () => {
  it("checks fresh and reopened replacement bytes without rewriting the source", async () => {
    const host = fixture((request) => ({
      payload: { ...(request.payload as typeof original), input: "[masked]" },
    }));
    for (const payload of [original, JSON.parse(saved) as typeof original]) {
      const receipt = await host.run({ ...event, payload });
      expect(receipt.payload).toEqual({ ...original, input: "[masked]" });
      expect(() => receipt.assertSendable(host.encode(receipt.payload)!)).not.toThrow();
      expect(() => receipt.assertSendable(host.encode(original)!)).toThrow(refusal);
      expect(JSON.stringify(payload)).toBe(saved);
    }
    expect("runBeforeModelRequestWithReceipt" in host.runner).toBe(false);
  });

  it("refuses a replacement from another registration with the same name", async () => {
    const host = fixture(() => undefined);
    host.registry.typedHooks[0] = {
      ...host.registration,
      handler: () => ({ payload: { ...original, input: "[other]" } }),
    };
    await expect(host.run()).rejects.toThrow(refusal);
  });

  it("refuses a different handler's replacement when the bound handler yields none", async () => {
    const host = fixture(() => undefined);
    host.registry.typedHooks.push({
      ...host.registration,
      registrationId: "fixture-other",
      handler: () => ({
        payload: { ...original, input: "[other]" },
        registration: host.registration,
      }),
    });
    await expect(host.run()).rejects.toThrow(refusal);
    await expect(host.runner.runBeforeModelRequest(event, {})).resolves.toMatchObject({
      payload: { input: "[other]" },
    });
  });

  it("refuses later in-place edits even when the other handler supplies no replacement", async () => {
    const host = fixture((request) => ({
      payload: { ...(request.payload as typeof original), input: "[masked]" },
    }));
    host.registry.typedHooks.push({
      ...host.registration,
      registrationId: "fixture-other",
      handler: (request: Parameters<ModelRegistration["handler"]>[0]) => {
        (request.payload as typeof original).input = marker;
      },
    });
    await expect(host.run()).rejects.toThrow(refusal);
    expect(JSON.stringify(original)).toBe(saved);
  });

  it("rechecks both the exact registration and the admitted owner at wire handoff", async () => {
    const host = fixture(() => ({ payload: { ...original, input: "[masked]" } }));
    const receipt = await host.run();
    const wire = host.encode(receipt.payload)!;
    host.registry.typedHooks.length = 0;
    expect(() => receipt.assertSendable(wire)).toThrow(refusal);
    host.registry.typedHooks.push(host.registration);
    host.retire();
    expect(() => receipt.assertSendable(wire)).toThrow(refusal);
  });

  it("refuses after the owner retires during the admitted hook", async () => {
    const pending = Promise.withResolvers<{ payload: typeof original }>();
    const entered = Promise.withResolvers<void>();
    const host = fixture(async () => {
      entered.resolve();
      return pending.promise;
    });
    const request = host.run();
    await entered.promise;
    host.retire();
    pending.resolve({ payload: { ...original, input: "[masked]" } });
    await expect(request).rejects.toThrow(refusal);
  });

  it("refuses a native timeout even if the mask supplies a late replacement", async () => {
    const pending = Promise.withResolvers<{ payload: typeof original }>();
    const host = fixture(() => pending.promise);
    host.registration.timeoutMs = 1;
    try {
      await expect(host.run()).rejects.toThrow(refusal);
      expect(host.errors).toEqual([]);
    } finally {
      pending.resolve({ payload: { ...original, input: "[masked]" } });
    }
  });

  it("refuses unsupported replacement shape and suppresses native error details", async () => {
    const unsupported = fixture(() => ({ payload: [] }));
    await expect(unsupported.run()).rejects.toThrow(refusal);
    const failure = fixture(() => {
      throw new Error(marker);
    });
    await expect(failure.run()).rejects.toThrow(refusal);
    expect(failure.errors).toEqual([]);
  });
});
