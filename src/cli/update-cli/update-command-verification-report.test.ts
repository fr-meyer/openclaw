import path from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { projectUpdateRunHistory } from "../../infra/update-run-history-projection.js";
import { recordUpdateRunStep, recordUpdateRunVerification } from "../../infra/update-run-ledger.js";
import { renderUpdateRunSummary } from "../../infra/update-run-notice.js";
import { createUpdateRunRecordFixture } from "../../infra/update-run-record.test-support.js";
import { recordUpdateRunVerificationRecord } from "../../infra/update-run-verification.js";
import { defaultRuntime } from "../../runtime.js";
import type { GatewayRestartSnapshot } from "../daemon-cli/restart-health.js";
import { observeUpdateGatewayReadiness } from "./update-command-readiness.js";
import { verifyUpdatedGateway } from "./update-command-verification.js";

vi.mock("../../infra/update-run-ledger.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../infra/update-run-ledger.js")>()),
  recordUpdateRunStep: vi.fn(),
  recordUpdateRunVerification: vi.fn(),
}));
vi.mock("../../runtime.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../runtime.js")>()),

  defaultRuntime: { error: vi.fn(), log: vi.fn() },
}));
vi.mock("./update-command-readiness.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./update-command-readiness.js")>()),
  observeUpdateGatewayReadiness: vi.fn(),
}));

beforeEach(() => {
  vi.clearAllMocks();
  vi.stubEnv("OPENCLAW_CONTAINER_HINT", undefined);
  vi.stubEnv("OPENCLAW_PROFILE", undefined);
});

afterEach(() => {
  vi.unstubAllEnvs();
});

it.each([
  [undefined, undefined],
  ["2026.9.2", false],
  ["2026.9.4", true],
] as const)(
  "records only the current startup identity and keeps the readiness failure (%s)",
  async (gatewayVersion, versionMatch) => {
    const runId = "11111111-1111-4111-8111-111111111111";
    const expectedVersion = "2026.9.4";
    const root =
      process.platform === "win32" ? "C:\\openclaw-update-fixture" : "/openclaw-update-fixture";
    const serviceEnv = { OPENCLAW_STATE_DIR: path.join(root, "state") };
    const record = createUpdateRunRecordFixture(runId, {
      status: "running",
      finishedAtMs: null,
      after: { version: expectedVersion },
      verification: {
        runningVersion: "2026.9.2",
        runningBuildId: "previous-build",
        versionMatch: true,
      },
    });
    vi.mocked(recordUpdateRunVerification).mockImplementation((_runId, facts) => {
      recordUpdateRunVerificationRecord(record, facts);
      return record;
    });
    const health: GatewayRestartSnapshot = {
      runtime: { status: "running", pid: 12345 },
      portUsage: { port: 19123, status: "busy", listeners: [], hints: [] },
      healthy: false,
      staleGatewayPids: [],
      expectedVersion,
      gatewayVersion,
      waitOutcome: "timeout",
      ...(gatewayVersion && gatewayVersion !== expectedVersion
        ? { versionMismatch: { expected: expectedVersion, actual: gatewayVersion } }
        : {}),
    };
    vi.mocked(observeUpdateGatewayReadiness).mockResolvedValue({
      health,
      readyz: false,
      http: undefined,
      launchAgentRecovery: null,
    });

    const verified = await verifyUpdatedGateway({
      result: { status: "ok", mode: "npm", root, steps: [], durationMs: 0 },
      opts: { json: true, run: { runId, env: serviceEnv } },
      serviceEnv,
      gatewayPort: 19123,
    });

    expect(verified.ok).toBe(false);
    expect(record.verification.runningVersion).toBe(gatewayVersion);
    expect(record.verification.runningBuildId).toBeUndefined();
    expect(record.verification.versionMatch).toBe(versionMatch);
    expect(record.verification.settled).toBe(false);
    const step = vi
      .mocked(recordUpdateRunStep)
      .mock.calls.find(([, row]) => row.step === "gateway verification")?.[1];
    expect(step?.failureFacts?.some(({ code }) => code === "version-mismatch")).toBe(
      versionMatch === false,
    );
    expect(step?.failureFacts).toContainEqual(
      expect.objectContaining({
        check: "settled",
        message: expect.stringContaining(
          "Gateway readiness was not verified; service status: running",
        ),
      }),
    );
    expect(defaultRuntime.error).toHaveBeenCalledWith(
      expect.stringContaining("openclaw gateway status --deep"),
    );
  },
);

it("keeps a live serving observation separate from recorded recovery advice", () => {
  const savedAdvice = "Inspect the recorded restart failure before retrying.";
  const record = createUpdateRunRecordFixture("11111111-1111-4111-8111-111111111111", {
    reason: "restart-unhealthy",
    origin: { nextAction: savedAdvice },
    verification: {
      serviceRunning: true,
      runningVersion: "2026.9.2",
      recovery: { serviceRestartSafe: false, reason: "runtime-verification-failed" },
    },
  });

  const live = projectUpdateRunHistory(record, { version: "2026.9.4" });

  expect(live).toContain("Last update run failed");
  expect(live).toContain("Gateway is serving 2026.9.4");
  expect(live).toContain("recorded serving version was 2026.9.2");
  expect(renderUpdateRunSummary(record)).toContain(`Next: ${savedAdvice}`);
  expect(record.origin.nextAction).toBe(savedAdvice);
  expect(record.status).toBe("failed");
  expect(record.verification.recovery?.serviceRestartSafe).toBe(false);
});
