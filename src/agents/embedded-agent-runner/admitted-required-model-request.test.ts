import type { Context, Model } from "openclaw/plugin-sdk/llm";
import { expect, it } from "vitest";
import type { PluginHookHandlerMap, PluginHookRegistration } from "../../plugins/hook-types.js";
import { PluginInstance } from "../../plugins/plugin-instance.js";
import { revokePluginRecord } from "../../plugins/registry-lifecycle.js";
import { createPluginRegistrars } from "../../plugins/registry-registrars.js";
import { createPluginRegistryState } from "../../plugins/registry-state.js";
import { withPluginRuntimeGenerationRegistryScope } from "../../plugins/runtime/generation-state.js";
import { createPluginRecord } from "../../plugins/status.test-helpers.js";
import { createAdmittedEmbeddedTurnSendGate } from "./admitted-required-model-request.js";

const model = { id: "fixture", provider: "fixture" } as Model;
const freshRow = {
  role: "tool",
  content: "synthetic private marker",
  tool_call_id: "fixture-call",
};
const encodedRow = JSON.stringify(freshRow);
const payloadFor = (toolRow: typeof freshRow, userText = "keep this") => ({
  model: "fixture",
  messages: [{ role: "user", content: userText }, toolRow],
  tools: [{ type: "function", function: { name: "fixture" } }],
});
const context: Context = { messages: [] };
const refusedOwner = "Required embedded model request owner is unavailable";
const refusedReceipt = "Required model request policy refused";

function setup(
  options: {
    allow?: boolean;
    conversation?: boolean;
    prompt?: boolean;
    register?: boolean;
    changeField?: "tool_choice" | "model" | "access_programs";
  } = {},
) {
  const state = createPluginRegistryState({
    logger: { debug() {}, error() {}, info() {}, warn() {} },
    runtime: {} as Parameters<typeof createPluginRegistryState>[0]["runtime"],
    activateGlobalSideEffects: false,
  });
  const record = createPluginRecord({ id: "fixture-mask-owner", origin: "workspace" });
  state.registry.plugins.push(record);
  const instance = new PluginInstance(record.id, { record, registry: state.registry });
  const { registerTypedHook } = createPluginRegistrars(state);
  let entered = 0;
  const handler: PluginHookHandlerMap["before_model_request"] = ({ payload, requestKind, runtime }) => {
    expect(requestKind).toBe("turn");
    expect(runtime).toBe("embedded");
    entered++;
    const body = payload as ReturnType<typeof payloadFor>;
    return {
      payload: {
        ...body,
        messages: body.messages.map((row) =>
          row.role === "tool" ? { ...row, content: "[masked]" } : row,
        ),
        ...(options.changeField ? { [options.changeField]: "unexpected replacement" } : {}),
      },
    };
  };
  const register = () =>
    registerTypedHook(
      record,
      "before_model_request",
      instance.wrap(handler),
      { registrationId: "fixture-mask" },
      {
        allowModelRequest: options.allow !== false,
        allowConversationAccess: options.conversation !== false,
        allowPromptModification: options.prompt !== false,
      },
    );
  if (options.register !== false) {
    register();
  }
  const registration = state.registry.typedHooks[0] as
    | PluginHookRegistration<"before_model_request">
    | undefined;
  const lifetime = new AbortController();
  const encode = (payload: unknown) => new TextEncoder().encode(JSON.stringify(payload));
  const wire: string[] = [];
  const bind = () =>
    createAdmittedEmbeddedTurnSendGate(
      { sessionKey: "fixture-session" },
      {
        record,
        registration,
        assertRunCurrent: () => lifetime.signal.throwIfAborted(),
        encodeForReceipt: encode,
      },
    );
  const within = <T>(run: () => T) =>
    withPluginRuntimeGenerationRegistryScope(state.registry, run);
  const request = async (
    send: ReturnType<typeof bind>,
    payload: unknown,
    onLookup?: () => void,
  ) => {
    const result = await send(
      { payload, context, model, encode, signal: lifetime.signal },
      {
        url: "https://fixture.invalid/request",
        capture: false,
        proxyEnv: {},
        lookupFn: async () => {
          onLookup?.();
          return [{ address: "93.184.216.34", family: 4 }];
        },
        init: { method: "POST" },
        async fetchImpl(_url, init) {
          const outgoing = init?.body;
          if (!(outgoing instanceof Uint8Array)) {
            throw new Error("Synthetic sender expected encoded bytes");
          }
          wire.push(new TextDecoder().decode(outgoing));
          return new Response(null, { status: 204 });
        },
      },
    );
    await result.release();
  };
  return {
    bind,
    registry: state.registry,
    record,
    register,
    within,
    wire,
    request,
    entered: () => entered,
    endRun: () => lifetime.abort(new Error("synthetic turn ended")),
  };
}

it("uses the native registration and guarded sender for fresh and reopened synthetic rows", async () => {
  const fixture = setup();
  await fixture.within(async () => {
    const send = fixture.bind();
    for (const row of [freshRow, JSON.parse(encodedRow)]) {
      await fixture.request(send, payloadFor(row));
      expect(JSON.stringify(row)).toBe(encodedRow);
    }
  });
  expect(fixture.entered()).toBe(2);
  const expected = payloadFor({ ...freshRow, content: "[masked]" });
  expect(fixture.wire.map((body) => JSON.parse(body))).toEqual([expected, expected]);
});

it("refuses missing registrations and each native registrar denial", () => {
  for (const options of [
    { register: false },
    { allow: false },
    { conversation: false },
    { prompt: false },
  ]) {
    const fixture = setup(options);
    expect(fixture.registry.typedHooks).toHaveLength(0);
    expect(() => fixture.within(fixture.bind)).toThrow(refusedOwner);
    expect(fixture.wire).toEqual([]);
  }
});

it("refuses a bound send outside the admitted generation", async () => {
  const fixture = setup();
  const send = fixture.within(fixture.bind);
  await expect(fixture.request(send, payloadFor(JSON.parse(encodedRow)))).rejects.toThrow(refusedReceipt);
  expect(fixture.wire).toEqual([]);
});

it("refuses a replacement native registration with the same registration id", async () => {
  const fixture = setup();
  await fixture.within(async () => {
    const send = fixture.bind();
    fixture.registry.typedHooks.length = 0;
    fixture.register();
    await expect(fixture.request(send, payloadFor(JSON.parse(encodedRow)))).rejects.toThrow(refusedReceipt);
  });
  expect(fixture.wire).toEqual([]);
});

it("refuses when the registry owner is revoked", async () => {
  const fixture = setup();
  await fixture.within(async () => {
    const send = fixture.bind();
    revokePluginRecord(fixture.registry, fixture.record);
    await expect(fixture.request(send, payloadFor(JSON.parse(encodedRow)))).rejects.toThrow(refusedReceipt);
  });
  expect(fixture.wire).toEqual([]);
});

it("rechecks the exact native owner after asynchronous transport preparation", async () => {
  const fixture = setup();
  await fixture.within(async () => {
    const send = fixture.bind();
    const revokeDuringLookup = () => revokePluginRecord(fixture.registry, fixture.record);
    await expect(
      fixture.request(send, payloadFor(JSON.parse(encodedRow)), revokeDuringLookup),
    ).rejects.toThrow(refusedReceipt);
  });
  expect(fixture.entered()).toBe(1);
  expect(fixture.wire).toEqual([]);
});

it("admits a new receipt on retry and stops after the host ends the turn", async () => {
  const fixture = setup();
  await fixture.within(async () => {
    const send = fixture.bind();
    await fixture.request(send, payloadFor(JSON.parse(encodedRow)));
    await fixture.request(send, payloadFor(JSON.parse(encodedRow), "retry text"));
    expect(fixture.entered()).toBe(2);
    fixture.endRun();
    await expect(fixture.request(send, payloadFor(JSON.parse(encodedRow)))).rejects.toThrow(
      "synthetic turn ended",
    );
  });
  const masked = { ...freshRow, content: "[masked]" };
  expect(fixture.wire.map((body) => JSON.parse(body))).toEqual([
    payloadFor(masked),
    payloadFor(masked, "retry text"),
  ]);
});

it("protects native tool, model and access fields before send", async () => {
  for (const changeField of ["tool_choice", "model", "access_programs"] as const) {
    const fixture = setup({ changeField });
    await fixture.within(async () => {
      await expect(
        fixture.request(fixture.bind(), payloadFor(JSON.parse(encodedRow))),
      ).rejects.toThrow("must not change");
    });
    expect(fixture.wire).toEqual([]);
  }
});
