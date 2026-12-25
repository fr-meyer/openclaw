import type { Context, Model } from "openclaw/plugin-sdk/llm";
import { afterEach, expect, it, vi } from "vitest";
import {
  fetchWithSsrFGuard,
  fetchWithSsrFGuardAndRequiredBody,
  type GuardedFetchOptions,
} from "../../infra/net/fetch-guard.js";
import { withGuardedFetchBeforeRequest } from "../../infra/net/fetch-request-authority.js";
import {
  initializeGlobalHookRunner,
  resetGlobalHookRunner,
} from "../../plugins/hook-runner-global.js";
import type { PluginHookAgentContext, PluginHookRegistration } from "../../plugins/hook-types.js";
import { createHookRunnerWithModelRequestReceipt } from "../../plugins/hooks.js";
import { createMockPluginRegistry } from "../../plugins/hooks.test-helpers.js";
import {
  createRequiredModelRequestSendGate,
  wrapStreamFnWithModelRequestGate,
} from "./model-request-hook.js";

type CapturedFixture = {
  requestBody?: unknown;
  response?: Response;
  error?: unknown;
};

const captureRequest = vi.hoisted(() => vi.fn<(event: CapturedFixture) => void>());

vi.mock("../../proxy-capture/runtime.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../proxy-capture/runtime.js")>()),
  prepareHttpCaptureForTransport: () => captureRequest,
  resolveDebugProxyFetchTransport: (fetch: typeof globalThis.fetch) => fetch,
}));

afterEach(resetGlobalHookRunner);
afterEach(() => {
  vi.unstubAllEnvs();
  captureRequest.mockClear();
});
const model = { id: "fixture", provider: "fixture" } as Model;
/** Sends one payload through the gate as a transport does and returns what it would send. */
function sendThroughGate(hookContext: PluginHookAgentContext) {
  return async (payload: unknown, requestModel: Model, context: Context) => {
    let sent: unknown;
    const streamFn = wrapStreamFnWithModelRequestGate(
      async (activeModel, _context, options) => {
        sent = (await options?.onPayload?.(payload, activeModel)) ?? payload;
        return undefined as never;
      },
      hookContext,
      "turn",
    );
    await streamFn(requestModel, context, {});
    return sent;
  };
}
it("dispatches final payload with detached provenance and the correct session", async () => {
  const source = {
    role: "user" as const,
    content: "outside",
    timestamp: 0,
    __openclaw: { senderIsOwner: false },
  };
  const context: Context = { messages: [source] };
  initializeGlobalHookRunner(
    createMockPluginRegistry([
      {
        hookName: "before_model_request",
        handler: async (raw, ctx) => {
          const [copy] = (raw as { messages: [typeof source] }).messages;
          expect(copy["__openclaw"].senderIsOwner).toBe(false);
          expect(ctx).toMatchObject({ sessionKey: "fixture-session" });
          copy.content = "modified copy";
          return { payload: { input: "withheld" } };
        },
      },
    ]),
  );
  const transform = sendThroughGate({ sessionKey: "fixture-session" });
  expect(await transform({ input: "outside" }, model, context)).toEqual({ input: "withheld" });
  expect(source.content).toBe("outside");
});
it("leaves the request intact when the plugin is absent", async () => {
  const payload = { input: "owner" };
  expect(await sendThroughGate({})(payload, model, { messages: [] })).toBe(payload);
});
it("rejects replacements that change the provider tool surface", async () => {
  const tools = [{ type: "function", name: "exec", strict: undefined }];
  const replace = (payload: unknown) => {
    initializeGlobalHookRunner(
      createMockPluginRegistry([
        { hookName: "before_model_request", handler: async () => ({ payload }) },
      ]),
    );
    return sendThroughGate({})({ input: "outside", tools }, model, { messages: [] });
  };
  // A JSON-cloned replacement drops undefined members; the wire bytes are unchanged.
  const cloned = { input: "withheld", tools: [{ type: "function", name: "exec" }] };
  expect(await replace(cloned)).toEqual(cloned);
  const hosted = { input: "withheld", tools: [...tools, { type: "web_search" }] };
  await expect(replace(hosted)).rejects.toThrow("must not change the provider tool surface");
  await expect(replace({ input: "withheld", tools, tool_choice: "required" })).rejects.toThrow();
});
it("rejects in-place mutation of protected fields, including with no replacement", async () => {
  const run = (handler: (event: { payload: unknown }) => unknown) => {
    initializeGlobalHookRunner(
      createMockPluginRegistry([
        { hookName: "before_model_request", handler: async (raw) => handler(raw as never) },
      ]),
    );
    const payload = { input: "outside", model: "fixture", tools: [{ type: "function" }] };
    return sendThroughGate({})(payload, model, { messages: [] });
  };
  const addHosted = ({ payload }: { payload: unknown }) => {
    (payload as { tools: unknown[] }).tools.push({ type: "web_search" });
  };
  await expect(run(addHosted)).rejects.toThrow("must not change the provider tool surface");
  await expect(
    run((event) => {
      addHosted(event);
      return { payload: event.payload };
    }),
  ).rejects.toThrow("must not change the provider tool surface");
});
it("rejects replacements that change the admitted model or access programs", async () => {
  const original = { input: "outside", model: "fixture", access_programs: { cyber: "standard" } };
  const replace = (payload: unknown) => {
    initializeGlobalHookRunner(
      createMockPluginRegistry([
        { hookName: "before_model_request", handler: async () => ({ payload }) },
      ]),
    );
    return sendThroughGate({})(original, model, { messages: [] });
  };
  const rewritten = { ...original, input: "withheld" };
  expect(await replace(rewritten)).toEqual(rewritten);
  await expect(replace({ ...rewritten, model: "other" })).rejects.toThrow("model");
  await expect(
    replace({ ...rewritten, access_programs: { cyber: "daybreak_red" } }),
  ).rejects.toThrow("access programs");
  await expect(replace({ input: "withheld", model: "fixture" })).rejects.toThrow();
});

const requiredRefusal = "Required model request policy refused";
const rawOutput = { input: "synthetic marker", toolCallId: "fixture-call", note: "keep this" };
const savedOutput = JSON.stringify(rawOutput);

function requiredSendFixture(indent?: number) {
  let current = true;
  let entered = 0;
  const registration: PluginHookRegistration<"before_model_request"> = {
    pluginId: "fixture-policy",
    hookName: "before_model_request",
    source: "test",
    handler: ({ payload }) => {
      entered++;
      return { payload: { ...(payload as typeof rawOutput), input: "[masked]" } };
    },
  };
  const registry = createMockPluginRegistry([]);
  registry.typedHooks.push(registration);
  const { runBeforeModelRequestWithReceipt } = createHookRunnerWithModelRequestReceipt(registry);
  const encode = (payload: unknown) =>
    new TextEncoder().encode(JSON.stringify(payload, null, indent));
  const gate = createRequiredModelRequestSendGate({ sessionKey: "fixture" }, "turn", {
    runWithReceipt: runBeforeModelRequestWithReceipt,
    binding: {
      registration,
      assertCurrent() {
        if (!current) {
          throw new Error("synthetic owner retired");
        }
      },
      encodeForReceipt: encode,
    },
  });
  const sent: string[] = [];
  return {
    gate,
    registration,
    registry,
    sent,
    entered: () => entered,
    retire: () => {
      current = false;
    },
    request: {
      payload: rawOutput,
      model,
      context: { messages: [] } as Context,
      encode,
      startSend: (bytes: Uint8Array, assertFinalBody: (actual: Uint8Array) => void) => {
        assertFinalBody(bytes);
        sent.push(new TextDecoder().decode(bytes));
      },
    },
  };
}

it("sends only attested bytes for fresh and reopened synthetic results and an alternate encoder", async () => {
  for (const indent of [undefined, 2]) {
    const fixture = requiredSendFixture(indent);
    for (const payload of [rawOutput, JSON.parse(savedOutput) as typeof rawOutput]) {
      await fixture.gate({ ...fixture.request, payload });
      expect(JSON.stringify(payload)).toBe(savedOutput);
    }
    expect(fixture.entered()).toBe(2);
    expect(fixture.sent).toEqual([
      JSON.stringify({ ...rawOutput, input: "[masked]" }, null, indent),
      JSON.stringify({ ...rawOutput, input: "[masked]" }, null, indent),
    ]);
  }
});

it("refuses missing registration without starting the sender", async () => {
  const fixture = requiredSendFixture();
  fixture.registry.typedHooks.length = 0;
  await expect(fixture.gate(fixture.request)).rejects.toThrow(requiredRefusal);
  expect(fixture.sent).toEqual([]);
});

it("rechecks the required registration after asynchronous final encoding", async () => {
  const fixture = requiredSendFixture();
  await expect(
    fixture.gate({
      ...fixture.request,
      async encode(payload) {
        await Promise.resolve();
        fixture.registry.typedHooks.length = 0;
        return fixture.request.encode(payload);
      },
    }),
  ).rejects.toThrow(requiredRefusal);
  expect(fixture.sent).toEqual([]);
});

it("refuses changed encoder bytes and keeps the fake sender idle", async () => {
  const fixture = requiredSendFixture();
  await expect(
    fixture.gate({
      ...fixture.request,
      encode: (payload) => fixture.request.encode({ ...(payload as object), input: "changed" }),
    }),
  ).rejects.toThrow(requiredRefusal);
  expect(fixture.sent).toEqual([]);
});

it("opens a new required receipt for each retry and refuses a retired owner", async () => {
  const fixture = requiredSendFixture();
  await fixture.gate(fixture.request);
  await fixture.gate(fixture.request);
  expect(fixture.entered()).toBe(2);
  fixture.retire();
  await expect(fixture.gate(fixture.request)).rejects.toThrow(requiredRefusal);
  expect(fixture.sent).toHaveLength(2);
});

it("keeps the signed protected-field check on the required branch", async () => {
  const fixture = requiredSendFixture();
  fixture.registration.handler = ({ payload }) => ({
    payload: { ...(payload as object), tools: [{ name: "unexpected-fixture-tool" }] },
  });
  await expect(fixture.gate(fixture.request)).rejects.toThrow("must not change");
  expect(fixture.sent).toEqual([]);
});

function guardedSenderFixture(statuses: number[], capture: GuardedFetchOptions["capture"] = false) {
  const wire: { method: string; text?: string }[] = [];
  let index = 0;
  const options: GuardedFetchOptions = {
    url: "https://fixture.invalid/request",
    capture,
    proxyEnv: {},
    lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
    async fetchImpl(_url, init) {
      const body = init?.body;
      wire.push({
        method: init?.method ?? "GET",
        ...(body instanceof Uint8Array ? { text: new TextDecoder().decode(body) } : {}),
      });
      const status = statuses[index++] ?? 204;
      return new Response(null, {
        status,
        ...(status === 303 || status === 307 ? { headers: { location: "/next" } } : {}),
      });
    },
  };
  const startSend = async (
    bytes: Uint8Array<ArrayBuffer>,
    verify: (actual: Uint8Array) => void,
  ) => {
    const result = await fetchWithSsrFGuardAndRequiredBody(
      {
        ...options,
        init: { method: "POST", body: new Blob([bytes]) },
      },
      verify,
    );
    await result.release();
  };
  return { wire, options, startSend };
}

it("checks the generated wire bytes after Blob preparation at each same-body redirect", async () => {
  const host = requiredSendFixture();
  const guarded = guardedSenderFixture([307, 204]);
  await host.gate({ ...host.request, startSend: guarded.startSend });
  expect(guarded.wire).toEqual([
    { method: "POST", text: JSON.stringify({ ...rawOutput, input: "[masked]" }) },
    { method: "POST", text: JSON.stringify({ ...rawOutput, input: "[masked]" }) },
  ]);
  expect(JSON.stringify(rawOutput)).toBe(savedOutput);
});

it("refuses a body-dropping redirect before its sender while optional redirect behavior survives", async () => {
  const host = requiredSendFixture();
  const guarded = guardedSenderFixture([303, 204]);
  await expect(host.gate({ ...host.request, startSend: guarded.startSend })).rejects.toThrow(
    "Required outbound body is unavailable",
  );
  expect(guarded.wire).toHaveLength(1);
  const optional = guardedSenderFixture([303, 204]);
  const response = await fetchWithSsrFGuard({
    ...optional.options,
    init: { method: "POST", body: new TextEncoder().encode(savedOutput) },
  });
  await response.release();
  expect(optional.wire).toEqual([{ method: "POST", text: savedOutput }, { method: "GET" }]);
});

it("checks the current registration again on a retry after an earlier send", async () => {
  const host = requiredSendFixture();
  const guarded = guardedSenderFixture([503, 204]);
  await host.gate({ ...host.request, startSend: guarded.startSend });
  await host.gate({ ...host.request, startSend: guarded.startSend });
  expect(host.entered()).toBe(2);
  host.retire();
  await expect(host.gate({ ...host.request, startSend: guarded.startSend })).rejects.toThrow(
    requiredRefusal,
  );
  expect(guarded.wire).toHaveLength(2);
});

it("refuses the raw send when the required verifier revokes request authority", async () => {
  const host = requiredSendFixture();
  const guarded = guardedSenderFixture([204]);
  let current = true;
  let checks = 0;
  let verifications = 0;

  const request = withGuardedFetchBeforeRequest(
    () => {
      checks++;
      if (!current) {
        throw new Error("fixture request authority revoked");
      }
    },
    () =>
      host.gate({
        ...host.request,
        startSend: (bytes, verify) =>
          guarded.startSend(bytes, (outbound) => {
            verify(outbound);
            verifications++;
            current = false;
          }),
      }),
  );

  await expect(request).rejects.toThrow("fixture request authority revoked");
  expect(verifications).toBe(1);
  expect(checks).toBe(1);
  expect(guarded.wire).toEqual([]);
});

it("sends the verified snapshot even if the original and inspection copy are changed", async () => {
  const guarded = guardedSenderFixture([204]);
  const verifiedText = JSON.stringify({ ...rawOutput, input: "[masked]" });
  const original = new TextEncoder().encode(verifiedText);

  const response = await fetchWithSsrFGuardAndRequiredBody(
    {
      ...guarded.options,
      init: { method: "POST", body: original },
    },
    (inspection) => {
      expect(new TextDecoder().decode(inspection)).toBe(verifiedText);
      original.fill(0);
      inspection.fill(1);
    },
  );
  await response.release();

  expect(guarded.wire).toEqual([{ method: "POST", text: verifiedText }]);
});

it("refuses an earlier receipt for changed retry bytes and then sends with a fresh receipt", async () => {
  const host = requiredSendFixture();
  const guarded = guardedSenderFixture([503, 204]);
  let earlierCheck: ((actual: Uint8Array) => void) | undefined;
  await host.gate({
    ...host.request,
    startSend: (bytes, verify) => {
      earlierCheck = verify;
      return guarded.startSend(bytes, verify);
    },
  });
  const retry = { ...rawOutput, note: "retry with different bytes" };
  await expect(
    guarded.startSend(host.request.encode({ ...retry, input: "[masked]" }), earlierCheck!),
  ).rejects.toThrow(requiredRefusal);
  expect(guarded.wire).toHaveLength(1);

  await host.gate({ ...host.request, payload: retry, startSend: guarded.startSend });
  expect(host.entered()).toBe(2);
  expect(guarded.wire).toEqual([
    { method: "POST", text: JSON.stringify({ ...rawOutput, input: "[masked]" }) },
    { method: "POST", text: JSON.stringify({ ...retry, input: "[masked]" }) },
  ]);
});

function enableCaptureFixture() {
  vi.stubEnv("OPENCLAW_DEBUG_PROXY_ENABLED", "true");
}

const captureMeta = { flowId: "fixture-flow", meta: { fixtureSource: "dummy" } };

function expectCaptureMetadataWithoutBody(statuses: (number | undefined)[]) {
  expect(captureRequest.mock.calls.map(([event]) => event.response?.status)).toEqual(statuses);
  for (const [event] of captureRequest.mock.calls) {
    expect(Object.hasOwn(event, "requestBody")).toBe(false);
    expect(event).toMatchObject({
      method: "POST",
      flowId: "fixture-flow",
      meta: { captureOrigin: "guarded-fetch", fixtureSource: "dummy" },
    });
  }
}

it("omits required request bytes from capture on a redirect and a fresh retry", async () => {
  enableCaptureFixture();
  const host = requiredSendFixture();
  const guarded = guardedSenderFixture([307, 204, 204], captureMeta);

  await host.gate({ ...host.request, startSend: guarded.startSend });
  await host.gate({
    ...host.request,
    payload: { ...rawOutput, note: "retry metadata fixture" },
    startSend: guarded.startSend,
  });

  expect(host.entered()).toBe(2);
  expect(guarded.wire).toHaveLength(3);
  expect(guarded.wire[2]?.text).toBe(
    JSON.stringify({ ...rawOutput, input: "[masked]", note: "retry metadata fixture" }),
  );
  expectCaptureMetadataWithoutBody([307, 204, 204]);
});

it("captures only the metadata of a sent hop before a required redirect refusal", async () => {
  enableCaptureFixture();
  const host = requiredSendFixture();
  const guarded = guardedSenderFixture([303, 204], captureMeta);

  await expect(host.gate({ ...host.request, startSend: guarded.startSend })).rejects.toThrow(
    "Required outbound body is unavailable",
  );
  expect(guarded.wire).toHaveLength(1);
  expectCaptureMetadataWithoutBody([303]);

  captureRequest.mockClear();
  const refused = guardedSenderFixture([], captureMeta);
  await expect(
    refused.startSend(new TextEncoder().encode(savedOutput), () => {
      throw new Error("dummy verifier refusal");
    }),
  ).rejects.toThrow("dummy verifier refusal");
  expect(refused.wire).toEqual([]);
  expect(captureRequest.mock.calls).toEqual([]);
});

it("omits the request body from capture when a verified sender rejects", async () => {
  enableCaptureFixture();
  const guarded = guardedSenderFixture([], captureMeta);
  const dummy = new TextEncoder().encode(savedOutput);
  const expected = new TextDecoder().decode(dummy);
  let attempts = 0;

  await expect(
    fetchWithSsrFGuardAndRequiredBody(
      {
        ...guarded.options,
        init: { method: "POST", body: dummy },
        async fetchImpl() {
          attempts++;
          throw new Error("dummy sender rejected");
        },
      },
      (actual) => {
        expect(new TextDecoder().decode(actual)).toBe(expected);
      },
    ),
  ).rejects.toThrow("dummy sender rejected");

  expect(attempts).toBe(1);
  expectCaptureMetadataWithoutBody([undefined]);
  expect(captureRequest.mock.calls[0]?.[0].error).toMatchObject({
    message: "dummy sender rejected",
  });
});

it("retains ordinary request-body capture for strings and prepared Blobs", async () => {
  enableCaptureFixture();
  const ordinary = guardedSenderFixture([204, 204], captureMeta);
  for (const body of [savedOutput, new Blob([savedOutput])]) {
    const result = await fetchWithSsrFGuard({
      ...ordinary.options,
      init: { method: "POST", body },
    });
    await result.release();
  }
  const captures = captureRequest.mock.calls.map(([event]) => event);
  expect(captures).toHaveLength(2);
  expect(captures[0]?.requestBody).toBe(savedOutput);
  expect(new TextDecoder().decode(captures[1]?.requestBody as Uint8Array)).toBe(savedOutput);
  for (const event of captures) {
    expect(event).toMatchObject({
      method: "POST",
      flowId: "fixture-flow",
      meta: { captureOrigin: "guarded-fetch", fixtureSource: "dummy" },
    });
  }
});
