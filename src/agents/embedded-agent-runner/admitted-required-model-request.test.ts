import { getHealthCheck } from "openclaw/plugin-sdk/health";
import type { Context, Model } from "openclaw/plugin-sdk/llm";
import { afterEach, expect, it } from "vitest";
import policyPlugin from "../../../extensions/policy/index.js";
import { CHECK_IDS } from "../../../extensions/policy/src/doctor/check-ids.js";
import {
  policyChecksEnabled,
  policySettings,
} from "../../../extensions/policy/src/doctor/policy-runtime.js";
import type { PluginHookHandlerMap, PluginHookRegistration } from "../../plugins/hook-types.js";
import { createHookRunner } from "../../plugins/hooks.js";
import { PluginInstance } from "../../plugins/plugin-instance.js";
import { revokePluginRecord } from "../../plugins/registry-lifecycle.js";
import { createPluginRegistrars } from "../../plugins/registry-registrars.js";
import {
  createPluginRegistryState,
  type PluginTypedHookPolicy,
} from "../../plugins/registry-state.js";
import { withPluginRuntimeGenerationRegistryScope } from "../../plugins/runtime/generation-state.js";
import { createPluginRecord } from "../../plugins/status.test-helpers.js";
import { closeProviderTransportDispatcherPool } from "../provider-transport-dispatcher-pool.js";
import { createAdmittedEmbeddedTurnSendGate } from "./admitted-required-model-request.js";

afterEach(closeProviderTransportDispatcherPool);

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
    isolated?: boolean;
    recordId?: string;
    wrongInstance?: boolean;
    outsideGeneration?: boolean;
    legacyEntry?: { hooks?: PluginTypedHookPolicy };
    changeField?: "tool_choice" | "model" | "access_programs";
  } = {},
) {
  const state = createPluginRegistryState({
    logger: { debug() {}, error() {}, info() {}, warn() {} },
    runtime: {} as Parameters<typeof createPluginRegistryState>[0]["runtime"],
    activateGlobalSideEffects: false,
  });
  const record = createPluginRecord({
    id: options.recordId ?? (options.isolated ? "policy" : "fixture-mask-owner"),
    origin: options.isolated ? "bundled" : "workspace",
  });
  state.registry.plugins.push(record);
  const instance = new PluginInstance(record.id, { record, registry: state.registry });
  const { registerTypedHook, registerRequiredPolicyModelRequestHook } = createPluginRegistrars(state);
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
  const policy = options.legacyEntry
    ? options.legacyEntry.hooks
    : {
        allowModelRequest: options.allow !== false,
        allowConversationAccess: options.conversation !== false,
        allowPromptModification: options.prompt !== false,
      };
  const register = () =>
    registerTypedHook(
      record,
      "before_model_request",
      instance.wrap(handler),
      { registrationId: "fixture-mask" },
      policy,
    );
  const selectRegistration = (): PluginHookRegistration<"before_model_request"> | undefined => {
    if (options.register === false) {
      return undefined;
    }
    if (options.isolated) {
      const registerIsolated = () =>
        registerRequiredPolicyModelRequestHook(
          record,
          options.wrongInstance ? handler : instance.wrap(handler),
          policy,
        );
      return options.outsideGeneration
        ? registerIsolated()
        : withPluginRuntimeGenerationRegistryScope(state.registry, registerIsolated);
    }
    register();
    // The ordinary fixture owns the only registration created by register().
    return state.registry.typedHooks[0] as PluginHookRegistration<"before_model_request"> | undefined;
  };
  const registration = selectRegistration();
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
    registration,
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


it("keeps the nominated policy outside ordinary native hook dispatch", async () => {
  const fixture = setup({ isolated: true });
  expect(Boolean(fixture.registration)).toBe(true);
  const runner = createHookRunner(fixture.registry);
  expect(runner.hasHooks("before_model_request")).toBe(false);
  const copiedRegistry = {
    ...fixture.registry,
    typedHooks: fixture.registry.typedHooks.map((hook) => ({ ...hook })),
  };
  expect(createHookRunner(copiedRegistry).hasHooks("before_model_request")).toBe(false);
  await fixture.within(async () => {
    for (const [runtime, requestKind] of [
      ["embedded", "turn"],
      ["embedded", "compaction"],
      ["embedded", "side_question"],
      ["cli", "turn"],
    ] as const) {
      await runner.runBeforeModelRequest(
        {
          runtime,
          requestKind,
          payload: payloadFor(freshRow),
          provider: model.provider,
          model: model.id,
          messages: [],
        },
        { sessionKey: "fixture-session" },
      );
    }
  });
  expect(fixture.entered()).toBe(0);
  expect(fixture.wire).toEqual([]);
});

it("refuses the nominated policy at an unqualified final sender before invocation", async () => {
  const fixture = setup({ isolated: true });
  expect(Boolean(fixture.registration)).toBe(true);
  await fixture.within(async () => {
    await expect(
      fixture.request(fixture.bind(), payloadFor(JSON.parse(encodedRow))),
    ).rejects.toThrow(refusedReceipt);
  });
  expect(fixture.entered()).toBe(0);
  expect(fixture.wire).toEqual([]);
});

it("keeps each native denial and rejects a different policy owner or a plain handler", () => {
  for (const options of [
    { allow: false },
    { prompt: false },
    { conversation: false },
    { recordId: "fixture-not-policy" },
    { wrongInstance: true },
    { outsideGeneration: true },
  ]) {
    const fixture = setup({ isolated: true, ...options });
    expect(fixture.registry.typedHooks).toHaveLength(0);
    expect(fixture.registration).toBe(undefined);
    expect(fixture.entered()).toBe(0);
    expect(fixture.wire).toEqual([]);
  }
});


it("keeps legacy Policy CLI and Doctor enabled without admitting a required mask", async () => {
  const legacyEntry: {
    enabled: boolean;
    config: { enabled: boolean };
    hooks?: PluginTypedHookPolicy;
  } = {
    enabled: true,
    config: { enabled: true },
  };
  const cfg = { plugins: { entries: { policy: legacyEntry } } };
  const doctorContext = { cfg } as Parameters<typeof policySettings>[0];
  const fixture = setup({ isolated: true, legacyEntry });

  const commands: string[] = [];
  const api: Pick<
    Parameters<typeof policyPlugin.register>[0],
    "config" | "pluginConfig" | "registerCli" | "on"
  > = {
    config: cfg,
    pluginConfig: legacyEntry.config,
    registerCli(_load, registration) {
      commands.push(...(registration?.descriptors ?? []).map(({ name }) => name));
    },
    on() {
      throw new Error("Legacy Policy registration unexpectedly added a typed hook");
    },
  };
  policyPlugin.register(api as Parameters<typeof policyPlugin.register>[0]);

  expect(commands).toEqual(["policy"]);
  expect(getHealthCheck(CHECK_IDS.policyMissingFile)?.source).toBe("policy");
  expect(policyChecksEnabled(doctorContext, policySettings(doctorContext))).toBe(true);
  expect(fixture.registration).toBe(undefined);
  expect(fixture.registry.typedHooks).toHaveLength(0);
  await expect(
    fixture.within(async () => fixture.request(fixture.bind(), payloadFor(freshRow))),
  ).rejects.toThrow(refusedOwner);
  expect(fixture.entered()).toBe(0);
  expect(fixture.wire).toEqual([]);
});
