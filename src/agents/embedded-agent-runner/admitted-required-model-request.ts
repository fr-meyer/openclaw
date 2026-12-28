import type { GuardedFetchOptions } from "../../infra/net/fetch-guard.js";
import type { PluginHookAgentContext, PluginHookRegistration } from "../../plugins/hook-types.js";
import { createHookRunnerWithModelRequestReceipt } from "../../plugins/hooks.js";
import { getPluginInstance, getPluginValueInstance } from "../../plugins/plugin-instance-scope.js";
import { capturePluginLifecycleAuthority } from "../../plugins/registry-lifecycle.js";
import type { PluginRecord } from "../../plugins/registry-types.js";
import { getPluginRuntimeGenerationRegistry } from "../../plugins/runtime/generation-state.js";
import { fetchWithProviderHttpGuardAndRequiredBody } from "../provider-transport-dispatcher-pool.js";
import { createRequiredModelRequestSendGate } from "./model-request-hook.js";

type RequiredTurnOwner = Readonly<{
  record: PluginRecord;
  registration?: PluginHookRegistration<"before_model_request">;
  assertRunCurrent: () => void;
  encodeForReceipt: (payload: unknown) => Uint8Array | undefined;
}>;

type RequiredTurnRequest = Omit<
  Parameters<ReturnType<typeof createRequiredModelRequestSendGate>>[0],
  "startSend"
>;
type RequiredTurnTransport = Omit<GuardedFetchOptions, "dispatcherPool" | "init" | "signal"> & {
  init?: Omit<RequestInit, "body" | "signal">;
};

function refuseRequiredOwner(): never {
  throw new Error("Required embedded model request owner is unavailable");
}

/** Bind only a registration already owned by this admitted embedded turn's generation. */
export function createAdmittedEmbeddedTurnSendGate(
  hookContext: PluginHookAgentContext,
  owner: RequiredTurnOwner,
) {
  const registry = getPluginRuntimeGenerationRegistry();
  const { record, registration, assertRunCurrent, encodeForReceipt } = owner;
  const instance = getPluginInstance(record);
  if (
    !registry ||
    !registration ||
    registration.hookName !== "before_model_request" ||
    registration.pluginId !== record.id ||
    !registry.plugins.includes(record) ||
    !registry.typedHooks.includes(registration) ||
    !instance
  ) {
    refuseRequiredOwner();
  }
  const handler = registration.handler;
  if (getPluginValueInstance(handler) !== instance) {
    refuseRequiredOwner();
  }
  const isOwnerCurrent = capturePluginLifecycleAuthority(registry, record, {
    scopedRuntime: true,
  });
  if (!isOwnerCurrent) {
    refuseRequiredOwner();
  }

  const assertCurrent = () => {
    assertRunCurrent();
    if (
      getPluginRuntimeGenerationRegistry() !== registry ||
      !registry.plugins.includes(record) ||
      !registry.typedHooks.includes(registration) ||
      registration.handler !== handler ||
      getPluginInstance(record) !== instance ||
      !instance.acceptingCalls ||
      instance.lifecycle.signal.aborted ||
      !isOwnerCurrent()
    ) {
      refuseRequiredOwner();
    }
  };
  assertCurrent();

  const { runBeforeModelRequestWithReceipt } = createHookRunnerWithModelRequestReceipt(registry);
  const send = createRequiredModelRequestSendGate(hookContext, "turn", {
    runWithReceipt: runBeforeModelRequestWithReceipt,
    binding: { registration, assertCurrent, encodeForReceipt },
  });
  return (request: RequiredTurnRequest, transport: RequiredTurnTransport) =>
    send({
      ...request,
      startSend: (body, assertFinalBody) =>
        fetchWithProviderHttpGuardAndRequiredBody(
          {
            ...transport,
            signal: request.signal,
            init: { ...transport.init, body },
          },
          assertFinalBody,
        ),
    });
}
