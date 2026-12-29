import type { ManagedTaskFlowExecute } from "./managed-task-flow-contract.js";
import {
  createManagedTaskFlowHost,
  type ManagedTaskFlowSessionAuthority,
} from "./managed-task-flow-host.js";
import { webhookActionSchema, type WebhookAction } from "./managed-task-flow-webhook-schema.js";
import { bindWebhookOperations } from "./managed-task-flow-webhook.js";

type Operations = ReturnType<typeof bindWebhookOperations>;
type Binding = Parameters<typeof bindWebhookOperations>[0];
type Delivery = NonNullable<Binding["delivery"]>;
type Access = Pick<Binding, "extension" | "summarize"> & {
  authority: ManagedTaskFlowSessionAuthority;
};
type VerifiedDelivery = Delivery & {
  /** Exact bounded JSON text authenticated by the transport, never re-read from a request. */
  body: string;
  assertCurrent(): void;
  /** Authenticate this precise action and any recording/cancel claim. The extension
   * must enforce the supplied guard at the mutation boundary, including after awaits. */
  authorize(action: WebhookAction, assertCurrent: () => void): Promise<Access | undefined>;
};
type Receive = (envelope: unknown) => Promise<unknown>;
export type ManagedTaskWebhookTransport = {
  /** The owner retains the listener, request guards, authentication and wire response mapping. */
  subscribe(receive: Receive): () => void | Promise<void>;
  authenticate(envelope: unknown): Promise<VerifiedDelivery | undefined>;
};

function requireGrant(value: unknown): asserts value {
  if (!value) {
    throw new Error("Managed task webhook unavailable");
  }
}

function fields<T extends WebhookAction>({ action: _action, ...payload }: T) {
  return payload;
}

function dispatch(operations: Operations, input: WebhookAction, controllerId: string) {
  switch (input.action) {
    case "create_flow":
      return operations.tryCreateManaged({ ...fields(input), controllerId });
    case "get_flow":
      return operations.get(input.flowId);
    case "list_flows":
      return operations.list();
    case "find_latest_flow":
      return operations.findLatest();
    case "resolve_flow":
      return operations.resolve(input.token);
    case "get_task_summary":
      return operations.getTaskSummary(input.flowId);
    case "set_waiting":
      return operations.setWaiting(fields(input));
    case "resume_flow":
      return operations.resume(fields(input));
    case "finish_flow":
      return operations.finish(fields(input));
    case "fail_flow":
      return operations.fail(fields(input));
    case "request_cancel":
      return operations.requestCancel(fields(input));
    case "cancel_flow":
      return operations.cancel(fields(input));
    case "run_task":
      return operations.runTask(fields(input));
  }
  throw new Error("Unsupported webhook action");
}

const reads = new Set([
  "get_flow",
  "list_flows",
  "find_latest_flow",
  "resolve_flow",
  "get_task_summary",
]);

/** Internal capability only. A delivery or a plugin session alone grants no access. */
export function attachManagedTaskWebhook(
  transport: ManagedTaskWebhookTransport,
  execute: ManagedTaskFlowExecute,
  assertPublisher: () => void,
) {
  let accepting = false;
  const pending = new Set<Promise<unknown>>();
  const authenticate = transport.authenticate.bind(transport);
  function active() {
    requireGrant(accepting);
    assertPublisher();
  }
  async function handle(envelope: unknown) {
    active();
    const verified = await authenticate(envelope);
    active();
    requireGrant(verified);
    verified.assertCurrent();
    const { sender, routeId, deliveryId, body } = verified;
    requireGrant(
      [sender, routeId, deliveryId].every(
        (k) => typeof k === "string" && k && k.trim() === k && k.length <= 256,
      ),
    );
    requireGrant(typeof body === "string" && Buffer.byteLength(body) <= 256 * 1024);
    const parsed = webhookActionSchema.safeParse(JSON.parse(body));
    requireGrant(parsed.success);
    const input = parsed.data;
    const current = () => {
      active();
      verified.assertCurrent();
    };
    current();
    let lease: (() => void) | undefined;
    const scope = await verified.authorize(structuredClone(input), () => {
      requireGrant(lease);
      lease();
    });
    current();
    requireGrant(scope);
    const { authority } = scope;
    const { ownerKey, controllerId, access } = authority;
    requireGrant(typeof ownerKey === "string" && ownerKey && ownerKey.trim() === ownerKey);
    requireGrant(controllerId === "webhook/v1" || controllerId === "webhooks/" + routeId);
    requireGrant(
      input.action !== "create_flow" || !input.controllerId || input.controllerId === controllerId,
    );
    requireGrant(access === "control" || (access === "read" && reads.has(input.action)));
    const assertCurrent = () => {
      current();
      authority.assertCurrent();
      requireGrant(
        authority.controllerId === controllerId &&
          authority.ownerKey === ownerKey &&
          authority.access === access &&
          Object.is(authority.legacyOwnerObservation, false),
      );
    };
    assertCurrent();
    const host = createManagedTaskFlowHost({
      assertCurrent,
      bindSessionAuthority() {
        assertCurrent();
        return authority;
      },
      execute,
      async cancel() {
        throw new Error("No native cancellation through the webhook");
      },
    });
    try {
      lease = assertCurrent;
      const session = { sessionKey: ownerKey };
      const operations = bindWebhookOperations({
        ownerKey,
        controllerId,
        delivery: { routeId, sender, deliveryId },
        flows: host.managedFlows.bindSession(session),
        runs: host.runs.bindSession(session),
        extension: scope.extension,
        summarize: scope.summarize,
      });
      assertCurrent();
      const result = await dispatch(operations, input, controllerId);
      assertCurrent();
      return result;
    } finally {
      lease = undefined;
      await host.close();
    }
  }
  const receive: Receive = async (envelope) => {
    requireGrant(accepting && pending.size < 32);
    const work = Promise.resolve().then(() => handle(envelope));
    pending.add(work);
    try {
      return await work;
    } catch {
      // The transport may not know whether a commit won. Never auto-retry.
      throw new Error("Managed task webhook unavailable");
    } finally {
      pending.delete(work);
    }
  };
  const unsubscribe = transport.subscribe(receive);
  requireGrant(typeof unsubscribe === "function");
  accepting = true;
  async function drain() {
    try {
      await unsubscribe();
    } finally {
      await Promise.allSettled(pending);
    }
  }
  let stopped: Promise<void> | undefined;
  return {
    stop() {
      accepting = false;
      stopped ??= Promise.resolve().then(drain);
      return stopped;
    },
  };
}
