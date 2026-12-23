import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as gatewayService from "../../daemon/service.js";
import { gatewayHealthResponse } from "../../gateway/health-response.test-support.js";
import { settleGitReleaseTrial } from "../../infra/git-release.js";
import { readPackageReleaseSlotSync } from "../../infra/package-release-slot-path.js";
import type { PackageUpdateTransaction } from "../../infra/package-update-swap-contract.js";
import {
  updateRunStepsFromResultStep,
  updateRunWarningMessages,
} from "../../infra/update-run-step.js";
import type { UpdateRunResult } from "../../infra/update-runner-types.js";
import { defaultRuntime } from "../../runtime.js";
import {
  callGateway,
  inspectPortUsage,
  makeGatewayService,
  requestReadinessProbe,
  resetRestartHealthMocks,
  restoreRestartHealthMocks,
} from "../daemon-cli/restart-health.test-helpers.js";
import { recordUpdatePackageCompletion } from "./update-command-terminal.js";
import { verifyUpdatedGateway } from "./update-command-verification.js";

vi.mock("../../infra/git-release.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../infra/git-release.js")>()),
  settleGitReleaseTrial: vi.fn(async () => undefined),
}));
vi.mock("../../infra/package-release-slot-path.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../infra/package-release-slot-path.js")>()),
  readPackageReleaseSlotSync: vi.fn(() => null),
}));

const gatewayPort = 19123;
const fixtureRoot =
  process.platform === "win32" ? "C:\\openclaw-update-fixture" : "/openclaw-update-fixture";
const serviceEnv = { OPENCLAW_STATE_DIR: path.join(fixtureRoot, "state") };

beforeEach(() => {
  vi.clearAllMocks();
  resetRestartHealthMocks();
  requestReadinessProbe.mockResolvedValue({ statusCode: 200, body: "" });
  vi.stubEnv("OPENCLAW_CONTAINER_HINT", undefined);
  vi.stubEnv("OPENCLAW_PROFILE", undefined);
  vi.spyOn(defaultRuntime, "log").mockImplementation(() => {});
  vi.spyOn(defaultRuntime, "error").mockImplementation(() => {});
});
afterEach(() => {
  restoreRestartHealthMocks();
  vi.unstubAllEnvs();
});

describe("update repair channel warnings", () => {
  it.each(["channel probe", "plugin load"] as const)(
    "completes verified activation with a named warning (%s)",
    async (fault) => {
      const service = makeGatewayService({ status: "running", pid: 8000 });
      service.isLoaded = vi.fn(async () => true);
      vi.spyOn(gatewayService, "resolveGatewayService").mockReturnValue(service);
      inspectPortUsage.mockImplementation(async (port) => ({
        port,
        status: "busy",
        listeners: [{ pid: 8000 }],
        hints: [],
      }));
      callGateway.mockImplementation(
        gatewayHealthResponse({
          server: { version: "2026.10.3", buildId: "candidate", bootId: "candidate-boot" },
          health: {
            channels:
              fault === "channel probe"
                ? { whatsapp: { probe: { ok: false, error: "re-pair required" } } }
                : {},
            ...(fault === "plugin load"
              ? {
                  plugins: {
                    errors: [{ id: "whatsapp", activated: true, error: "dependency missing" }],
                  },
                }
              : {}),
          },
        }),
      );
      const result: UpdateRunResult = {
        status: "ok",
        mode: "npm",
        root: fixtureRoot,
        after: { version: "2026.10.3", buildId: "candidate" },
        steps: [],
        durationMs: 0,
      };
      const onVerified = vi.fn();
      const validation = await verifyUpdatedGateway({
        result,
        opts: { json: true },
        serviceEnv,
        gatewayPort,
        expectedVersion: "2026.10.3",
        expectedBuildId: "candidate",
        requireRunningService: true,
        onVerified,
      });
      expect(validation.ok).toBe(true);
      if (fault === "plugin load") {
        expect(validation.summary).toBe(
          "Gateway service, version, channels, and readiness verified; plugin failures need a retry.",
        );
        expect(validation.pluginWarnings).toEqual([
          expect.objectContaining({
            pluginId: "whatsapp",
            reason: "dependency missing",
            message:
              'Plugin "whatsapp" could not be loaded. Run `openclaw doctor --fix` to check and repair the load problem.',
            guidance: ["openclaw doctor --fix"],
          }),
        ]);
      } else {
        expect(validation.summary).toContain("channel warnings need attention");
        expect(validation.pluginWarnings).toBeUndefined();
      }
      expect(onVerified).toHaveBeenCalledOnce();
      expect(requestReadinessProbe).toHaveBeenCalledWith(
        expect.objectContaining({ pathname: "/readyz", port: gatewayPort }),
      );
      expect(settleGitReleaseTrial).toHaveBeenCalledExactlyOnceWith(fixtureRoot);
      expect(readPackageReleaseSlotSync).not.toHaveBeenCalled();
      expect(result.steps[0]).toMatchObject({ name: "gateway verification", exitCode: 0 });
      expect(result.steps[0]?.failureFacts).toBeUndefined();
      const complete = vi.fn<PackageUpdateTransaction["complete"]>(async () => undefined);
      await expect(
        recordUpdatePackageCompletion(
          {
            root: fixtureRoot,
            opts: { json: true },
            packageTransaction: {
              backupRoot: path.join(fixtureRoot, "backup"),
              complete,
              rollback: vi.fn(),
            },
          },
          result,
          () => {},
        ),
      ).resolves.toBeUndefined();
      expect(complete).toHaveBeenCalledExactlyOnceWith(
        { activationVerified: true },
        expect.any(Function),
      );
      const warnings = updateRunWarningMessages(
        result.steps.flatMap(updateRunStepsFromResultStep),
      ).join("\n");
      if (fault === "channel probe") {
        expect(warnings).toContain("whatsapp: re-pair required");
        expect(warnings).toContain("openclaw channels status --probe");
        expect(warnings).toContain("openclaw health --json");
      }
      expect(result.recovery?.serviceRestartSafe).not.toBe(false);
    },
  );

  it.each([false, true])("warns about stopped channels after repair (json=%s)", async (json) => {
    const service = makeGatewayService({ status: "stopped" });
    vi.spyOn(gatewayService, "resolveGatewayService").mockReturnValue(service);
    inspectPortUsage.mockImplementation(async (port) => ({
      port,
      status: "busy",
      listeners: [{ pid: 8000 }],
      hints: [],
    }));
    callGateway.mockImplementation(
      gatewayHealthResponse({
        server: { version: "2026.9.8", buildId: "candidate", bootId: "candidate-boot" },
        health: {
          channels: {
            telegram: {
              configured: true,
              running: true,
              probe: { ok: true },
              accounts: {
                default: { configured: true, running: true },
                suppressed: {
                  configured: true,
                  running: false,
                  lastError: "restart-loop breaker tripped",
                },
                stopped: { configured: true, running: false },
                disabled: { enabled: false, configured: true, running: false },
                unconfigured: { configured: false, running: false },
              },
            },
            discord: { configured: true, running: false },
          },
        },
      }),
    );
    const result: UpdateRunResult = {
      status: "error",
      mode: "npm",
      root: fixtureRoot,
      steps: [],
      durationMs: 0,
    };
    const validation = await verifyUpdatedGateway({
      result,
      opts: { json },
      purpose: "recovery",
      serviceEnv,
      gatewayPort,
      expectedVersion: "2026.9.8",
      expectedBuildId: "candidate",
      waitForStartup: false,
    });
    expect(validation.ok).toBe(true);
    expect(requestReadinessProbe).toHaveBeenCalledWith(
      expect.objectContaining({ pathname: "/readyz", port: gatewayPort }),
    );
    expect(settleGitReleaseTrial).toHaveBeenCalledExactlyOnceWith(fixtureRoot);
    expect(readPackageReleaseSlotSync).not.toHaveBeenCalled();
    expect(result.steps[0]).toMatchObject({ exitCode: 0 });
    const warnings = updateRunWarningMessages(
      result.steps.flatMap(updateRunStepsFromResultStep),
    ).join("\n");
    for (const id of ["telegram/suppressed", "telegram/stopped", "discord"]) {
      expect(warnings).toContain(id);
    }
    expect(warnings).toContain("restart-loop breaker tripped");
    expect(warnings).not.toContain("telegram/disabled");
    expect(warnings).not.toContain("telegram/unconfigured");
    expect(validation.summary).toContain("channel warnings");
    if (json) {
      expect(defaultRuntime.log).not.toHaveBeenCalled();
    } else {
      expect(vi.mocked(defaultRuntime.log).mock.calls.flat().join("\n")).toContain(
        "Channel health warning (telegram/suppressed: restart-loop breaker tripped)",
      );
    }
  });
});
