import { expect, it, vi } from "vitest";
import { buildOpenAIProvider } from "../extensions/openai/api.js";
import { runProviderPluginAuthMethodUnpersisted } from "../src/plugins/provider-auth-method.js";
import { createNonExitingRuntime } from "../src/runtime.js";
import { WizardSession } from "../src/wizard/session.js";

const guardedFetch = vi.hoisted(() => vi.fn());
const loopback = vi.hoisted<{
  port: number;
  boundPorts: number[];
  closedAttempts: number[];
}>(() => ({
  port: 0,
  boundPorts: [],
  closedAttempts: [],
}));
vi.mock("openclaw/plugin-sdk/ssrf-runtime", () => ({ fetchWithSsrFGuard: guardedFetch }));
vi.mock("node:http", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:http")>();
  return {
    ...actual,
    createServer: (...args: Parameters<typeof actual.createServer>) => {
      const server = actual.createServer(...args);
      const listen = server.listen.bind(server);
      vi.spyOn(server, "listen").mockImplementation((...listenArgs) => {
        if (listenArgs[0] === 8080) {
          // Isolate the test, but reuse its first real port so a leaked listener still fails.
          listenArgs[0] = loopback.port;
          server.once("listening", () => {
            const address = server.address();
            if (address && typeof address !== "string") {
              loopback.port = address.port;
              loopback.boundPorts.push(address.port);
              const attempt = loopback.boundPorts.length;
              server.once("close", () => loopback.closedAttempts.push(attempt));
            }
          });
        }
        return listen(...listenArgs);
      });
      return server;
    },
  };
});

function classifyRetryError(error: string | undefined): string {
  switch (error) {
    case undefined:
      return "missing";
    case "Login cancelled":
      return "login-cancelled";
    case "Sign-in timed out":
    case "The operation was aborted due to timeout":
      return "sign-in-timeout";
    case "wizard: session not running":
      return "wizard-not-running";
    default:
      if (error.startsWith("listen EADDRINUSE:")) {
        return "listen-EADDRINUSE";
      }
      if (error.startsWith("listen EACCES:")) {
        return "listen-EACCES";
      }
      return "unrecognized-message-omitted";
  }
}

it("releases the SIWC callback port when OAuth expires before the wizard note is acknowledged", async () => {
  const method = buildOpenAIProvider().auth.find((entry) => entry.id === "siwc");
  if (!method) {
    throw new Error("OpenAI did not register its SIWC method");
  }
  const timeout = new AbortController();
  const timeoutSignal = vi.spyOn(AbortSignal, "timeout").mockReturnValueOnce(timeout.signal);
  const start = () =>
    new WizardSession(async (prompter, signal) => {
      await runProviderPluginAuthMethodUnpersisted({
        config: {},
        runtime: createNonExitingRuntime(),
        method,
        prompter,
        signal,
        existingProfiles: [],
        isRemote: false,
      });
    });
  const session = start();
  let retry: WizardSession | undefined;
  try {
    const pending = await session.next();
    expect(pending.step).toMatchObject({
      type: "note",
      externalUrl: expect.stringContaining("/api/accounts/authorize?"),
    });
    expect(timeoutSignal).toHaveBeenCalledWith(5 * 60_000);
    // Expire OAuth while the longer-lived wizard still awaits acknowledgement.
    timeout.abort(new DOMException("Sign-in timed out", "TimeoutError"));
    // Retry only after the expired runner has released its callback listener.
    await session.whenSettled();
    const closedAttemptsAtSettlement = [...loopback.closedAttempts];
    expect(await session.next()).toMatchObject({
      done: true,
      status: "error",
      error: "Login cancelled",
    });

    retry = start();
    // SIWC publishes this note only after its callback listener has bound successfully.
    const retryNext = await retry.next();
    const retryDiagnostic = retryNext.done
      ? JSON.stringify({
          status: retryNext.status,
          errorCategory: classifyRetryError(retryNext.error),
          errorLength: retryNext.error?.length,
          port: loopback.port,
          boundPorts: loopback.boundPorts.slice(0, 2),
          closedAttemptsAtSettlement: closedAttemptsAtSettlement.slice(0, 2),
          closedAttemptsAtRetryResult: loopback.closedAttempts.slice(0, 2),
        })
      : undefined;
    expect(retryNext, retryDiagnostic).toMatchObject({
      done: false,
      step: {
        type: "note",
        externalUrl: expect.stringContaining("/api/accounts/authorize?"),
      },
    });
    expect(loopback.port).toBeGreaterThan(0);
    expect(loopback.boundPorts).toEqual([loopback.port, loopback.port]);
    expect(guardedFetch).not.toHaveBeenCalled();
  } finally {
    session.cancel();
    retry?.cancel();
    await Promise.all([session.whenSettled(), retry?.whenSettled()]);
    timeoutSignal.mockRestore();
  }
});
