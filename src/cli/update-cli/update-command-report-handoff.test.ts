import { afterEach, expect, it, vi } from "vitest";
import { createUpdateRunRecordFixture } from "../../infra/update-run-record.test-support.js";
import { updateRunStepsFromResultStep } from "../../infra/update-run-step.js";
import { defaultRuntime, ExitError } from "../../runtime.js";
import { createPreMutationUpdateResult, UpdateCommandFailure } from "./update-command-result.js";
import { withUpdateFailureTriage } from "./update-command-triage.js";

const doctorCheck = "core/doctor/runtime-tool-schemas";
const mocks = vi.hoisted(() => ({
  confirm: vi.fn(),
  diagnose: vi.fn(),
  getRun: vi.fn<typeof import("../../infra/update-run-ledger.js").getUpdateRun>(),
  metadataUnavailable: false,
  select: vi.fn(),
  submit: vi.fn(),
}));
vi.mock("../../commands/configure.shared.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../commands/configure.shared.js")>()),
  confirm: mocks.confirm,
  select: mocks.select,
}));
vi.mock("../../flows/doctor-health-contributions.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../flows/doctor-health-contributions.js")>()),

  resolveDoctorContributionHealthChecks: async () => {
    if (mocks.metadataUnavailable) {
      throw new Error("Fixture metadata unavailable after capture");
    }
    return [{ id: doctorCheck }];
  },
}));
vi.mock("../../infra/update-failure-report.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../infra/update-failure-report.js")>()),
  submitUpdateFailureReport: mocks.submit,
}));
vi.mock("../../infra/update-run-ledger.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../infra/update-run-ledger.js")>()),
  getUpdateRun: mocks.getRun,
}));
vi.mock("../../infra/update-triage.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../infra/update-triage.js")>()),

  prepareUpdateFailureTriage: async () => mocks.diagnose,
}));
vi.mock("../one-shot-exit.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../one-shot-exit.js")>()),

  exitCliAfterOutput: (_runtime: unknown, code: number) => {
    throw new ExitError(code);
  },
}));
vi.mock("../terminal-interactivity.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../terminal-interactivity.js")>()),
  isTerminalInteractive: () => true,
}));

afterEach(() => {
  mocks.metadataUnavailable = false;
  mocks.getRun.mockReset();
  mocks.select.mockReset();
  vi.clearAllMocks();
  vi.restoreAllMocks();
});

it.each(["node-runtime-preflight", "managed-service-handoff-failed"] as const)(
  "preserves %s in one sanitized preview of the captured refusal",
  async (reason) => {
    const env = { OPENCLAW_STATE_DIR: "/fixture/state" };
    const run = { runId: "11111111-1111-4111-8111-111111111111", env };
    const root = "/fixture/installation";
    const node = reason === "node-runtime-preflight";
    const message = node
      ? "Target package: openclaw@2026.9.4; Minimum Node engine: 24.22.1; Running Node: 22.23.2"
      : "Cannot locate the installed updater; run `openclaw doctor` before retrying.";
    const diagnostic = node
      ? "Node at /fixture/synthetic-private-node cannot run the requested package."
      : message;
    const output = vi.spyOn(defaultRuntime, "log").mockImplementation(() => {});
    const errors = vi.spyOn(defaultRuntime, "error").mockImplementation(() => {});
    const previews = () =>
      output.mock.calls
        .map(([value]) => value)
        .filter(
          (value): value is string =>
            typeof value === "string" && value.startsWith("# OpenClaw update failure report\n"),
        );
    mocks.select.mockResolvedValueOnce("report").mockResolvedValue("dismiss");
    mocks.confirm.mockImplementation(async () => {
      expect(previews()).toHaveLength(1);
      expect(mocks.submit).not.toHaveBeenCalled();
      return false;
    });

    await expect(
      withUpdateFailureTriage({ run }, { env }, async () => {
        mocks.metadataUnavailable = true;
        const result = createPreMutationUpdateResult(
          {
            root,
            installKind: "package",
            mode: node ? "unknown" : "npm",
            reason,
            message: diagnostic,
            failureFacts: node
              ? [
                  { check: "node-runtime", code: reason, affectedKey: "engines.node", message },
                  { check: doctorCheck, code: "doctor-failed", message: "ECONNREFUSED" },
                ]
              : undefined,
            opts: { run },
            controlPlaneUpdateSentinelMeta: null,
          },
          { status: "error" },
        );
        const recorded = createUpdateRunRecordFixture(run.runId, {
          reason: result.reason ?? null,
          target: { kind: "package" },
          steps: result.steps.flatMap(updateRunStepsFromResultStep),
        });
        mocks.getRun.mockImplementation((id) => (id === run.runId ? recorded : undefined));
        throw new UpdateCommandFailure({ ...result, runId: run.runId }, 1, diagnostic);
      }),
    ).rejects.toMatchObject({ code: 1 });

    expect(mocks.select).toHaveBeenCalledOnce();
    expect(mocks.getRun).toHaveBeenCalledExactlyOnceWith(run.runId, { env });
    const bodies = previews();
    expect(bodies).toHaveLength(1);
    expect(bodies[0]).toContain(`Reason code: ${reason}`);
    expect(bodies[0]).toContain(message);
    if (node) {
      expect(bodies[0]).toContain(
        "Failing check node-runtime (node-runtime-preflight); key engines.node",
      );
      expect(bodies[0]).toContain(`${doctorCheck} (doctor-failed)`);
    } else {
      expect(bodies[0]).not.toContain("[redacted-diagnostic]");
    }
    expect(bodies[0]).not.toContain("synthetic-private-node");
    expect(mocks.confirm).toHaveBeenCalledExactlyOnceWith({
      message: "Submit this sanitized report to openclaw/openclaw now?",
      initialValue: false,
    });
    expect(output).toHaveBeenCalledWith("Update failure report cancelled.");
    expect(errors).not.toHaveBeenCalled();
    expect(mocks.diagnose).not.toHaveBeenCalled();
    expect(mocks.submit).not.toHaveBeenCalled();
  },
);
