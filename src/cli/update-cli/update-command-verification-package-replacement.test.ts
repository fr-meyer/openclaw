import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as gatewayService from "../../daemon/service.js";
import { gatewayHealthResponse } from "../../gateway/health-response.test-support.js";
import { settleGitReleaseTrial } from "../../infra/git-release.js";
import { readPackageReleaseSlotSync } from "../../infra/package-release-slot-path.js";
import { recordUpdateRunStep, recordUpdateRunVerification } from "../../infra/update-run-ledger.js";
import { isUpdateRunVerificationConfirmed } from "../../infra/update-run-verification.js";
import type { UpdateRunResult } from "../../infra/update-runner-types.js";
import { mockProcessPlatform } from "../../test-utils/vitest-spies.js";
import {
  callGateway,
  inspectPortUsage,
  makeGatewayService,
  requestReadinessProbe,
  resetRestartHealthMocks,
  restoreRestartHealthMocks,
} from "../daemon-cli/restart-health.test-helpers.js";
import { runUpdatedInstallGatewayCommand } from "./update-command-service-command.js";
import { maybeRestartService } from "./update-command-service.js";

vi.mock("../../infra/git-release.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../infra/git-release.js")>()),
  settleGitReleaseTrial: vi.fn(async () => undefined),
}));
vi.mock("../../infra/package-release-slot-path.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../infra/package-release-slot-path.js")>()),
  readPackageReleaseSlotSync: vi.fn(() => null),
}));
vi.mock("../../infra/update-run-ledger.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../infra/update-run-ledger.js")>()),
  recordUpdateRunStep: vi.fn(),
  recordUpdateRunVerification: vi.fn(),
}));
vi.mock("../../infra/update-run-report-health.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../infra/update-run-report-health.js")>()),
  readUpdateRunReportHealth: vi.fn(async () => ({ kind: "unavailable" })),
}));
vi.mock("../../runtime.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../runtime.js")>()),
  defaultRuntime: { log: vi.fn(), error: vi.fn() },
}));
vi.mock("../../infra/gateway-supervision.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../infra/gateway-supervision.js")>()),
  assertGatewayServiceMutationAllowed: vi.fn(),
}));
vi.mock("./update-command-config-snapshot.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./update-command-config-snapshot.js")>()),
  createUpdateConfigSnapshot: vi.fn(async () => undefined),
}));
vi.mock("./update-command-service-command.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./update-command-service-command.js")>()),
  runUpdatedInstallGatewayCommand: vi.fn(async () => "accepted"),
}));

const gatewayPort = 19123;
const fixtureRoot =
  process.platform === "win32" ? "C:\\openclaw-update-fixture" : "/openclaw-update-fixture";
const serviceEnv = { OPENCLAW_STATE_DIR: path.join(fixtureRoot, "state") };

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(recordUpdateRunVerification).mockReset();
  vi.mocked(recordUpdateRunStep).mockReset();
  resetRestartHealthMocks();
  requestReadinessProbe.mockResolvedValue({ statusCode: 200, body: "" });
  vi.stubEnv("OPENCLAW_CONTAINER_HINT", undefined);
  vi.stubEnv("OPENCLAW_PROFILE", undefined);
});
afterEach(() => {
  restoreRestartHealthMocks();
  vi.unstubAllEnvs();
});

describe("package replacement observation with --no-restart", () => {
  it.each(
    (["npm", "pnpm", "bun"] as const).flatMap((mode) =>
      (
        [
          "ready",
          "starting",
          "old-version",
          "old-build",
          "missing-build",
          "retained-identity",
        ] as const
      ).map((state) => ({ mode, state })),
    ),
  )(
    "observes a package watcher restart without failing --no-restart ($mode, $state)",
    async ({ mode, state }) => {
      const verified = state === "ready" || state === "retained-identity";
      mockProcessPlatform("linux");
      vi.spyOn(gatewayService, "resolveGatewayService").mockReturnValue(
        makeGatewayService({ status: "running", pid: 8000 }),
      );
      inspectPortUsage.mockImplementation(async (port) => ({
        port,
        status: "busy",
        listeners: [{ pid: 8000, commandLine: "openclaw-gateway" }],
        hints: [],
      }));
      callGateway.mockImplementation(
        state === "starting"
          ? async () => {
              throw new Error("gateway timeout after 3000ms");
            }
          : gatewayHealthResponse({
              server: {
                version:
                  state === "old-version" || state === "retained-identity"
                    ? "2026.9.7"
                    : "2026.9.8",
                buildId:
                  state === "missing-build"
                    ? undefined
                    : state === "old-build"
                      ? "previous-build"
                      : state === "retained-identity"
                        ? "retained-build"
                        : "candidate",
                bootId: "watcher-successor",
              },
            }),
      );
      const result: UpdateRunResult = {
        status: "ok",
        mode,
        root: fixtureRoot,
        after: { version: "2026.9.8", buildId: "candidate" },
        steps: [],
        durationMs: 0,
      };
      const outcome = await maybeRestartService({
        result,
        opts: { json: true, restart: false, run: { runId: "watcher-restart", env: serviceEnv } },
        shouldRestart: false,
        observePackageReplacement: true,
        expectedGatewayIdentity:
          state === "retained-identity"
            ? { version: "2026.9.7", buildId: "retained-build" }
            : undefined,
        refreshServiceEnv: false,
        serviceEnv,
        gatewayPort,
        timeoutMs: 1000,
      });
      expect(outcome).toBe("ok");
      expect(runUpdatedInstallGatewayCommand).not.toHaveBeenCalled();
      expect(readPackageReleaseSlotSync).not.toHaveBeenCalled();
      if (verified) {
        expect(requestReadinessProbe).toHaveBeenCalledWith(
          expect.objectContaining({ pathname: "/readyz", port: gatewayPort }),
        );
        expect(settleGitReleaseTrial).toHaveBeenCalledExactlyOnceWith(fixtureRoot);
      } else {
        expect(settleGitReleaseTrial).not.toHaveBeenCalled();
      }
      expect(result.status).toBe("ok");
      expect(result.steps).toHaveLength(1);
      expect(result.steps[0]?.failureFacts).toBeUndefined();
      expect(result.steps[0]?.termination).toBeUndefined();
      expect(result.steps[0]?.advisory?.message).toEqual(
        verified ? undefined : expect.stringContaining("--no-restart"),
      );
      expect(recordUpdateRunVerification).toHaveBeenCalledWith(
        "watcher-restart",
        expect.objectContaining({
          versionMatch: state === "starting" ? undefined : verified,
        }),
        expect.anything(),
      );
      const facts = vi.mocked(recordUpdateRunVerification).mock.calls.at(-1)?.[1];
      expect(facts && isUpdateRunVerificationConfirmed(facts)).toBe(verified);
      if (state === "old-build") {
        expect(facts?.runningBuildId).toBe("previous-build");
        expect(result.steps[0]?.advisory?.message).toContain("candidate");
        expect(result.steps[0]?.advisory?.message).toContain("previous-build");
        expect(result.steps[0]?.advisory?.message).toContain("Gateway build mismatch");
        expect(facts?.versionMatch).toBe(false);
        expect(facts?.settled).toBe(false);
      }
    },
  );
});
