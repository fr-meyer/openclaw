import { beforeEach, expect, it, vi } from "vitest";
import { sanitizeTriageUpdateFailure } from "../../commands/triage-update.js";
import { formatErrorMessage } from "../../infra/errors.js";
import type { UpdateRunResult } from "../../infra/update-runner-types.js";
import { verifyUpdateFailureRecovery } from "./update-command-failure-recovery.js";
import type { PreManagedServiceStop } from "./update-command-service-context-types.js";
import type { verifyUpdatedGateway } from "./update-command-verification.js";

const doubles = vi.hoisted(() => ({
  restart: vi.fn(async () => "failed" as const),
  verify: vi.fn<typeof verifyUpdatedGateway>(async () => ({
    ok: false,
    summary: "fixture Gateway remains stopped",
  })),
}));
vi.mock("../../infra/gateway-lock.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../infra/gateway-lock.js")>()),

  readActiveGatewayLockPort: async () => 18789,
}));
vi.mock("../../infra/package-json.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../infra/package-json.js")>()),
  readPackageVersion: async () => "2026.12.12",
}));
vi.mock("../../infra/update-git-runtime.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../infra/update-git-runtime.js")>()),
  readBuiltGatewayBuildId: async () => undefined,
}));
vi.mock("../../process/exec-spawn.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../process/exec-spawn.js")>()),
  withCommandProcessScope: (run: () => Promise<unknown>) => run(),
}));
vi.mock("./update-command-service-recovery.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./update-command-service-recovery.js")>()),

  maybeRestartServiceAfterFailedMutableUpdate: doubles.restart,
}));
vi.mock("./update-command-verification.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./update-command-verification.js")>()),

  readFailedUpdateGatewayState: async () => ({ serviceRunning: false }),
  verifyUpdatedGateway: doubles.verify,
}));

const root = "/fixture/install";
const stateDir = "/fixture/state";
const env = { OPENCLAW_STATE_DIR: stateDir };
const unverified = { serviceRestartSafe: false, reason: "runtime-verification-failed" } as const;
const verified = { serviceRestartSafe: true, version: "2026.12.12" } as const;
const preManagedServiceStop = {
  inspected: true,
  runtimeInspected: true,
  running: true,
  stopped: true,
  serviceEnv: env,
  serviceUpdateVerdict: {
    kind: "owned",
    root,
    fingerprint: "fixture",
    refreshDefinition: false,
  },
} satisfies PreManagedServiceStop;

function failedResult(mode: UpdateRunResult["mode"]): UpdateRunResult {
  return { status: "error", mode, reason: "update-failed", durationMs: 0, steps: [] };
}

beforeEach(() => {
  vi.clearAllMocks();
});

it.each([
  ["caught Git failure with no verdict", "git", true, true, undefined, 0],
  ["caught Git failure with unsafe verdict", "git", true, true, unverified, 0],
  ["caught Git failure with verified verdict", "git", true, true, verified, 1],
  ["returned Git failure", "git", true, false, unverified, 1],
  ["caught Git failure before mutation", "git", false, true, unverified, 1],
  ["caught package failure", "npm", true, true, unverified, 1],
] as const)(
  "checks the owned stopped Gateway after a %s",
  async (_name, mode, mutationStarted, caught, recovery, starts) => {
    const cause = new Error("fixture update failure");
    const result = await verifyUpdateFailureRecovery({
      result: { ...failedResult(mode), recovery },
      root,
      opts: {},
      env,
      mutationStarted,
      ...(caught ? { failure: { cause, detail: cause.message } } : {}),
      serviceStopped: true,
      preManagedServiceStop,
    });

    expect(doubles.restart).toHaveBeenCalledTimes(starts);
    expect(doubles.verify).toHaveBeenCalledOnce();
    expect(result.verification).toMatchObject({
      serviceRunning: false,
      readyz: false,
      settled: false,
    });
  },
);

it.each([
  { name: "no verdict", recovery: undefined, restartSafe: false },
  { name: "unsafe verdict", recovery: unverified, restartSafe: false },
  { name: "verified verdict", recovery: verified, restartSafe: true },
])("keeps a healthy observation separate from Git recovery with $name", async (fixture) => {
  const observed = {
    serviceRunning: true,
    readyz: true,
    coreReady: true,
    versionMatch: true,
    settled: true,
    pid: 42,
  };
  doubles.verify.mockImplementationOnce(async ({ result, purpose, preserveGitReleaseTrial }) => {
    result.verification = {
      ...observed,
      settled: purpose !== "recovery" || !preserveGitReleaseTrial,
    };
    return { ok: true, summary: "fixture Gateway responds successfully" };
  });

  const cause = new Error("fixture Git update failed after mutation");
  const result = await verifyUpdateFailureRecovery({
    result: { ...failedResult("git"), recovery: fixture.recovery },
    root,
    opts: {},
    env,
    mutationStarted: true,
    failure: { cause, detail: cause.message },
    serviceStopped: true,
    preManagedServiceStop,
  });

  expect(doubles.verify).toHaveBeenCalledOnce();
  expect(doubles.verify.mock.calls[0]?.[0].preserveGitReleaseTrial).toBe(
    fixture.restartSafe ? undefined : true,
  );
  expect(doubles.restart).toHaveBeenCalledTimes(fixture.restartSafe ? 1 : 0);
  expect(result).toMatchObject({
    status: "error",
    reason: "update-failed",
    recovery: fixture.restartSafe ? verified : unverified,
    verification: { ...observed, settled: fixture.restartSafe },
  });
});

it("retains the nested cause in the bounded Git update failure report", () => {
  const cause = new Error("ENOSPC while replacing runtime files");
  const error = new Error(
    "updater interrupted after mutation: " + "replacement verification detail; ".repeat(12),
    { cause },
  );
  const detail = formatErrorMessage(error);
  const report = sanitizeTriageUpdateFailure(
    {
      error: detail,
      result: {
        ...failedResult("git"),
        recovery: unverified,
        steps: [{ name: "update", exitCode: 1, stderrTail: detail }],
      },
    },
    { env, stateDir },
  );
  expect(report.error).toContain("updater interrupted after mutation");
  expect(report.error).toContain(cause.message);
  expect(report).toMatchObject({
    result: { steps: [{ stderrTail: expect.stringContaining(cause.message) }] },
  });
});
