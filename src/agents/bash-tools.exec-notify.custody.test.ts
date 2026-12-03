import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createDeferred, withinTest } from "../../test/helpers/promise.js";
import type {
  SessionEventReceipt,
  SessionEventTarget,
} from "../auto-reply/reply/session-event-contract.js";
import type { enqueueSessionEventForHost } from "../auto-reply/reply/session-event-handoff.js";
import { captureGatewayOperatorRunAuthority } from "../gateway/operator-run-authority.js";
import { readOperatorToolGatewayAuthority } from "../gateway/operator-tool-gateway-authority.js";
import { withOperatorToolGatewayAuthority } from "../gateway/server-plugin-in-process-dispatch.js";
import {
  createContext,
  createOperatorClient,
} from "../gateway/server-plugin-in-process-dispatch.test-support.js";
import {
  getPluginRuntimeGatewayRequestScope,
  withPluginRuntimeGatewayRequestScope,
} from "../plugins/runtime/gateway-request-scope.js";
import type { SpawnInput } from "../process/supervisor/types.js";
import { roleScopesAllow } from "../shared/operator-scope-compat.js";
import { withOpenClawTestState } from "../test-utils/openclaw-test-state.js";
import {
  createOperationalRunInstanceRef,
  type AdmittedRunOperatorAuthority,
} from "./admitted-run-context.js";
import { markBackgrounded, removeNotifyOnExit } from "./bash-process-registry.js";
import { resetProcessRegistryForTests } from "./bash-process-registry.test-support.js";
import { runExecProcess } from "./bash-tools.exec-runtime.js";
import { createRunExit, runtimeManagedRun } from "./bash-tools.exec-runtime.test-support.js";
import {
  captureGatewayToolCallerAssertion,
  getGatewayToolCallerIdentity,
  withGatewayToolCallerIdentity,
} from "./tools/gateway-caller-context.js";

type ExitEventOptions = Parameters<typeof enqueueSessionEventForHost>[1] & {
  // Keep the same test source type-checkable against the pre-fix API too.
  operatorAuthority?: AdmittedRunOperatorAuthority;
};
const seam = vi.hoisted(() => ({
  target: vi.fn<(agentId: string, sessionKey: string) => Promise<SessionEventTarget>>(),
  enqueue: vi.fn<(text: string, options: ExitEventOptions) => SessionEventReceipt>(),
  spawn: vi.fn(),
}));
// Unit seams: no process/model/session admission runs here. All source, continuation,
// refcount, invocation lifetime and caller ALS code remains real and unmocked.
vi.mock("../auto-reply/reply/session-event-handoff.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../auto-reply/reply/session-event-handoff.js")>()),
  captureSessionEventTargetForHost: seam.target,
  enqueueSessionEventForHost: seam.enqueue,
}));
vi.mock("../process/supervisor/index.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../process/supervisor/index.js")>()),
  getProcessSupervisor: () => ({ spawn: seam.spawn, cancel: vi.fn(), cancelScope: vi.fn() }),
}));

beforeEach(() => {
  seam.spawn.mockReset();
  seam.enqueue.mockReset();
  seam.target.mockReset().mockImplementation(async (agentId, sessionKey) => ({
    agentId,
    sessionKey,
    sessionId: "exec-custody",
    generation: "unit-target",
  }));
});
afterEach(() => resetProcessRegistryForTests());

async function withLateExec(
  output: string,
  inspect: (fixture: {
    run: Awaited<ReturnType<typeof runExecProcess>>;
    exit: ReturnType<typeof createDeferred<ReturnType<typeof createRunExit>>>;
    settled: ReturnType<typeof createDeferred<Awaited<SessionEventReceipt["settled"]>>>;
    receipt: SessionEventReceipt;
    source: AdmittedRunOperatorAuthority;
    abort: AbortController;
  }) => Promise<void>,
) {
  await withOpenClawTestState({ scenario: "minimal" }, async () => {
    const context = createContext();
    context.resolveGatewayContext = () => context;
    const client = createOperatorClient({
      profileName: "exec-custody",
      // Write implies read; approvals is not implied and must be removed by the ceiling.
      scopes: ["operator.write", "operator.approvals"],
    });
    const abort = new AbortController();
    const captured = await captureGatewayOperatorRunAuthority({
      client,
      context,
      sourceAuthority: {
        signal: abort.signal,
        assertCurrent: () => abort.signal.throwIfAborted(),
      },
    });
    expect(captured).toBeDefined();
    const source = captured!.authority;
    client.internal = { ...client.internal, operatorRunAuthority: source };
    const exit = createDeferred<ReturnType<typeof createRunExit>>();
    const settled = createDeferred<Awaited<SessionEventReceipt["settled"]>>();
    const receipt: SessionEventReceipt = {
      id: "unit-exec-occurrence",
      accepted: Promise.resolve({ ok: true }),
      settled: settled.promise,
      cancel: vi.fn(() => {
        settled.resolve({ status: "cancelled", executionStarted: false, delivered: false });
        return true;
      }),
    };
    seam.enqueue.mockReturnValue(receipt);
    seam.spawn.mockImplementation(async (input: SpawnInput) => ({
      ...runtimeManagedRun(input, output),
      wait: () => exit.promise,
    }));
    let launchCurrent = true;
    let callerCheck: ReturnType<typeof captureGatewayToolCallerAssertion> | undefined;
    let invocation: ReturnType<typeof readOperatorToolGatewayAuthority>;
    let run: Awaited<ReturnType<typeof runExecProcess>> | undefined;
    try {
      run = await withPluginRuntimeGatewayRequestScope(
        { client, context, resolveGatewayContext: () => context, isWebchatConnect: () => false },
        () =>
          withOperatorToolGatewayAuthority(
            { scopes: ["operator.write"], operatorRunAuthority: source },
            () =>
              withGatewayToolCallerIdentity(
                {
                  agentId: "main",
                  sessionKey: "agent:main:exec-custody",
                  operationalRunInstance: createOperationalRunInstanceRef("exec-custody"),
                  operatorAuthority: source,
                  receiptAuthority: () => launchCurrent,
                },
                async () => {
                  callerCheck = captureGatewayToolCallerAssertion();
                  invocation = readOperatorToolGatewayAuthority();
                  return runExecProcess({
                    command: "unit-controlled-exit",
                    workdir: process.cwd(),
                    env: process.env as Record<string, string>,
                    usePty: false,
                    warnings: [],
                    timeoutSec: null,
                    maxOutput: 2_000,
                    pendingMaxOutput: 2_000,
                    agentId: "main",
                    sessionKey: "agent:main:exec-custody",
                    scopeKey: "agent:main:exec-custody",
                    notifyOnExit: true,
                    notifyOnExitEmptySuccess: false,
                  });
                },
              ),
          ),
      );
      launchCurrent = false;
      markBackgrounded(run.session);
      captured!.release();
      // The original caller/invocation really ended before the controlled late exit.
      expect(invocation?.signal.aborted).toBe(true);
      expect(() => callerCheck?.("agent")).toThrow();
      expect(() => source.assertCurrent()).not.toThrow();
      await inspect({ run, exit, settled, receipt, source, abort });
    } finally {
      launchCurrent = false;
      exit.resolve(createRunExit());
      settled.resolve({ status: "cancelled", executionStarted: false, delivered: false });
      await run?.promise;
      captured!.release();
    }
  });
}

describe("late exec completion source custody", () => {
  it.for([true, false])(
    "retains the original narrowed source through receipt settlement (delivered=%s)",
    async (delivered, { signal }) => {
      await withLateExec("late output", async ({ run, exit, settled, source }) => {
        let submission:
          | {
              caller: ReturnType<typeof getGatewayToolCallerIdentity>;
              invocation: ReturnType<typeof readOperatorToolGatewayAuthority>;
              ambient: AdmittedRunOperatorAuthority | undefined;
              options: ExitEventOptions;
            }
          | undefined;
        seam.enqueue.mockImplementationOnce((_text, options) => {
          // Capture observations only. Product notification catches must not swallow
          // test assertions, so every assertion below runs outside the seam.
          submission = {
            caller: getGatewayToolCallerIdentity(),
            invocation: readOperatorToolGatewayAuthority(),
            ambient: getPluginRuntimeGatewayRequestScope()?.client?.internal?.operatorRunAuthority,
            options,
          };
          return {
            id: "unit-exec-occurrence",
            cancel: () => false,
            accepted: Promise.resolve({ ok: true }),
            settled: settled.promise,
          };
        });
        exit.resolve(createRunExit());
        await withinTest(run.promise, signal);
        expect(seam.enqueue).toHaveBeenCalledOnce();
        expect(submission).toBeDefined();
        expect(submission?.caller).toBeUndefined();
        expect(submission?.invocation).toBeUndefined();
        const admitted = submission?.options.operatorAuthority;
        expect(admitted?.source).toBe(source.source);
        expect(admitted?.scopes).toEqual(["operator.write"]);
        expect(
          roleScopesAllow({
            role: "operator",
            requestedScopes: ["operator.approvals"],
            allowedScopes: source.scopes,
          }),
        ).toBe(true);
        expect(
          roleScopesAllow({
            role: "operator",
            requestedScopes: ["operator.approvals"],
            allowedScopes: admitted?.scopes ?? [],
          }),
        ).toBe(false);
        expect(submission?.ambient?.source).toBe(source.source);
        expect(submission?.ambient?.scopes).toEqual(["operator.write"]);
        expect(
          roleScopesAllow({
            role: "operator",
            requestedScopes: ["operator.approvals"],
            allowedScopes: submission?.ambient?.scopes ?? [],
          }),
        ).toBe(false);
        // Process cleanup is already done, but notification custody is still live.
        expect(() => source.assertCurrent()).not.toThrow();
        expect(() => submission?.options.assertCurrent?.()).not.toThrow();
        expect(() => admitted?.assertCurrent()).not.toThrow();
        settled.resolve({ status: "completed", executionStarted: true, delivered });
        await settled.promise;
        expect(() => source.assertCurrent()).toThrow(/no longer active/);
      });
    },
  );

  it.for(["empty-suppression", "no-target", "enqueue-throw"] as const)(
    "releases untransferred custody on %s",
    async (path, { signal }) => {
      if (path === "no-target") {
        seam.target.mockRejectedValueOnce(new Error("unit target absent"));
      }
      await withLateExec(
        path === "empty-suppression" ? "" : "late output",
        async ({ run, exit, source }) => {
          if (path === "enqueue-throw") {
            seam.enqueue.mockImplementationOnce(() => {
              throw new Error("unit enqueue refused");
            });
          }
          exit.resolve(createRunExit());
          await withinTest(run.promise, signal);
          expect(seam.enqueue).toHaveBeenCalledTimes(path === "enqueue-throw" ? 1 : 0);
          expect(() => source.assertCurrent()).toThrow(/no longer active/);
        },
      );
    },
  );

  it.for(["rejected-admission", "rejected-settlement", "cancelled"] as const)(
    "releases transferred custody on %s",
    async (path, { signal }) => {
      await withLateExec("late output", async ({ run, exit, settled, receipt, source }) => {
        if (path === "rejected-admission") {
          seam.enqueue.mockReturnValueOnce({
            ...receipt,
            accepted: Promise.resolve({ ok: false, error: "unit admission refused" }),
          });
        }
        exit.resolve(createRunExit());
        await withinTest(run.promise, signal);
        expect(seam.enqueue).toHaveBeenCalledOnce();
        expect(() => source.assertCurrent()).not.toThrow();
        if (path === "rejected-admission") {
          settled.resolve({
            status: "failed",
            executionStarted: false,
            delivered: false,
            error: "unit admission refused",
          });
        } else if (path === "rejected-settlement") {
          settled.reject(new Error("unit receipt rejected"));
        } else {
          // Use the same notification-removal primitive as request cancellation.
          // Visible registry eviction deliberately does not cancel live custody.
          expect(run.session.notifyOnExitRemoval).toBe(receipt.cancel);
          removeNotifyOnExit(run.session);
          expect(receipt.cancel).toHaveBeenCalledOnce();
          expect(run.session.notifyOnExitRemoval).toBeUndefined();
          removeNotifyOnExit(run.session);
          expect(receipt.cancel).toHaveBeenCalledOnce();
        }
        await settled.promise.catch(() => undefined);
        expect(() => source.assertCurrent()).toThrow(/no longer active/);
      });
    },
  );

  it("does not admit a completion after the original source is genuinely aborted", async ({
    signal,
  }) => {
    await withLateExec("late output", async ({ run, exit, source, abort }) => {
      const reason = new Error("unit original source revoked");
      abort.abort(reason);
      expect(() => source.assertCurrent()).toThrow();
      exit.resolve(createRunExit());
      await withinTest(run.promise, signal);
      expect(seam.enqueue).not.toHaveBeenCalled();
    });
  });
});
