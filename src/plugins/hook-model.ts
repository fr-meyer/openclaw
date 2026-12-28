import { withoutIncognitoLlmContent } from "./hook-agent-observations.js";
import type {
  HookContext,
  HookEvent,
  HookResult,
  ModifyingHookPolicy,
} from "./hook-runner-types.js";
import type { PluginHookRegistration } from "./hook-types.js";

type Policy = "before_model_request";
type Observation = "model_call_started" | "model_call_ended" | "llm_input" | "llm_output";
type Registration = PluginHookRegistration<Policy>;

const modelRequestPolicy = {
  eventForHandler: (event, result) => (result ? { ...event, payload: result.payload } : event),
  mergeResults: (_previous, next) => next,
} satisfies ModifyingHookPolicy<Policy>;

type RequiredModelRequestPolicy = Readonly<{
  registration: Registration;
  assertCurrent: () => void;
  encodeForReceipt: (payload: unknown) => Uint8Array | undefined;
}>;

function refuseRequiredModelRequest(): never {
  throw new Error("Required model request policy refused");
}

/** A host-owned bridge. The registration witness and wire check stay outside plugin events. */
export function createModelRequestReceiptRunner(
  run: (
    event: HookEvent<Policy>,
    ctx: HookContext<Policy>,
    policy: ModifyingHookPolicy<Policy>,
  ) => Promise<HookResult<Policy> | undefined>,
  isRegistered: (registration: Registration, ctx: HookContext<Policy>) => boolean,
) {
  return async (
    event: HookEvent<Policy>,
    ctx: HookContext<Policy>,
    binding: RequiredModelRequestPolicy,
  ) => {
    const { registration, assertCurrent: assertOwnerCurrent, encodeForReceipt } = binding;
    const assertEligible = () => {
      assertOwnerCurrent();
      if (!isRegistered(registration, ctx)) {
        refuseRequiredModelRequest();
      }
    };
    const witness: { observed?: true; bytes?: Buffer } = {};
    try {
      assertEligible();
      const detached = structuredClone(event);
      if (!encodeForReceipt(detached.payload)) {
        refuseRequiredModelRequest();
      }
      const result = await run(detached, ctx, {
        ...modelRequestPolicy,
        assertHandlerBoundaryActive: assertEligible,
        onHandlerError: refuseRequiredModelRequest,
        onHandlerResult: ({ hook, result: replacement }) => {
          if (hook !== registration) {
            return;
          }
          if (witness.observed) {
            refuseRequiredModelRequest();
          }
          witness.observed = true;
          const property = replacement && Object.getOwnPropertyDescriptor(replacement, "payload");
          if (!property || !("value" in property)) {
            return;
          }
          const bytes = encodeForReceipt(property.value);
          if (!bytes) {
            refuseRequiredModelRequest();
          }
          witness.bytes = Buffer.from(bytes);
        },
      });
      assertEligible();
      const approved = witness.bytes;
      if (!result || !approved) {
        refuseRequiredModelRequest();
      }
      const payload = result.payload;
      const effective = encodeForReceipt(payload);
      if (!effective || !approved.equals(effective)) {
        refuseRequiredModelRequest();
      }
      return {
        payload,
        // Call immediately before handing the actual encoded body to the transport.
        assertSendable(encoded: Uint8Array): void {
          try {
            assertEligible();
            if (!approved.equals(encoded)) {
              refuseRequiredModelRequest();
            }
          } catch {
            refuseRequiredModelRequest();
          }
        },
      };
    } catch {
      return refuseRequiredModelRequest();
    }
  };
}

/** Keep model policy and observation bindings together; incognito only omits observations. */
export function createModelHookBindings(
  bindPolicy: (
    name: Policy,
    policy: ModifyingHookPolicy<Policy>,
  ) => (
    event: HookEvent<Policy>,
    ctx: HookContext<Policy>,
  ) => Promise<HookResult<Policy> | undefined>,
  bindObservation: <K extends Observation>(
    name: K,
  ) => (event: HookEvent<K>, ctx: HookContext<K>) => Promise<void>,
) {
  return {
    runModelCallStarted: bindObservation("model_call_started"),
    runModelCallEnded: bindObservation("model_call_ended"),
    runBeforeModelRequest: bindPolicy("before_model_request", modelRequestPolicy),
    runLlmInput: withoutIncognitoLlmContent(bindObservation("llm_input")),
    runLlmOutput: withoutIncognitoLlmContent(bindObservation("llm_output")),
  };
}
