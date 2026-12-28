import { expect, it, vi } from "vitest";
import { createGatewayRestartRecovery } from "../cli/gateway-cli/run-loop-startup.js";
import { triageGatewayStartupFailure } from "../cli/gateway-cli/startup-triage.js";
import { runUpdateFailureTriage } from "./update-triage.js";

vi.mock("./update-triage.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./update-triage.js")>()),
  runUpdateFailureTriage: vi.fn(),
}));

it("collects startup diagnostics without retrying Gateway startup", async () => {
  const diagnose = vi.mocked(runUpdateFailureTriage);
  diagnose.mockResolvedValue({ status: "completed", hint: "Synthetic diagnostics." });
  const runtime = { log: vi.fn(), error: vi.fn(), exit: vi.fn() };
  const logger = { info: vi.fn(), error: vi.fn() };
  const recovery = createGatewayRestartRecovery(
    {
      onRestartStartupFailure: (error, signal) =>
        triageGatewayStartupFailure(runtime, error, signal),
    },
    logger,
    null,
  );

  const fixtureEnv = { OPENCLAW_TEST_TRIAGE: "synthetic" };
  vi.stubGlobal("process", Object.create(process, { env: { value: fixtureEnv } }));
  try {
    await expect(recovery.attempt(new Error("synthetic startup refusal"))).resolves.toBe(false);
  } finally {
    vi.unstubAllGlobals();
  }

  expect(diagnose.mock.calls.length).toBe(1);
  const diagnostics = diagnose.mock.calls[0]?.[0];
  expect(diagnostics?.mode).toBe("non-interactive");
  expect(diagnostics?.failure.error).toBe("startup: synthetic startup refusal");
  expect(diagnostics?.signal).toBeInstanceOf(AbortSignal);
  const observedEnv = diagnostics?.target.env;
  expect(
    observedEnv !== undefined &&
      Object.keys(observedEnv).length === 1 &&
      observedEnv.OPENCLAW_TEST_TRIAGE === fixtureEnv.OPENCLAW_TEST_TRIAGE,
  ).toBe(true);
  expect(logger.info).toHaveBeenCalledWith(
    "Automatic startup recovery did not complete; awaiting manual recovery.",
  );
  expect(logger.error).not.toHaveBeenCalled();
  expect(runtime.exit).not.toHaveBeenCalled();
});
