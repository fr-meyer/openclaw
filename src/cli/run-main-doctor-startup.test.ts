import { afterEach, expect, it, vi } from "vitest";
import { prepareDoctorCliStartup } from "./run-main-doctor-startup.js";

const { bridge, preflight } = vi.hoisted(() => ({ bridge: vi.fn(), preflight: vi.fn() }));
// mock-isolation: Model the transport parent without spawning Doctor or creating a result file.
vi.mock("./run-main-doctor-result.js", () => ({ tryRunDoctorResultBridge: bridge }));
// mock-isolation: Test startup ordering without opening state databases or running update migrations.
vi.mock("../commands/doctor-update-schema-guard.js", () => ({
  preflightUpdateDoctorCli: preflight,
}));

afterEach(() => {
  vi.unstubAllEnvs();
  vi.resetAllMocks();
});

const argv = ["node", "openclaw", "doctor"];
const proof = "OPENCLAW_DOCTOR_BACKUP_REUSE_PROOF";
const result = "OPENCLAW_UPDATE_POST_INSTALL_DOCTOR_RESULT_PATH";

it("keeps the handled stdout transport parent out of Doctor preflight", async () => {
  vi.stubEnv(result, " - ");
  vi.stubEnv(proof, "{}");
  bridge.mockResolvedValue(true);
  await expect(prepareDoctorCliStartup(argv, { json: false })).resolves.toEqual({ handled: true });
  expect(bridge).toHaveBeenCalledWith(argv);
  expect(preflight).not.toHaveBeenCalled();
});

it.each([false, true])(
  "preserves Doctor full integrity selection (%s)",
  async (fullIntegrityCheck) => {
    vi.stubEnv(result, "");
    vi.stubEnv(proof, undefined);
    const marker = { fixture: "preflight" };
    preflight.mockResolvedValue(marker);
    const args = fullIntegrityCheck ? [...argv, "--full-integrity-check"] : argv;
    await expect(prepareDoctorCliStartup(args, { json: true })).resolves.toEqual({
      handled: false,
      preflight: marker,
    });
    expect(bridge).not.toHaveBeenCalled();
    expect(preflight).toHaveBeenCalledTimes(1);
    expect(preflight).toHaveBeenCalledWith({ json: true, fullIntegrityCheck });
  },
);

it.each(["", "-"])(
  "refuses malformed reuse proof before update preflight (transport %j)",
  async (path) => {
    vi.stubEnv("OPENCLAW_UPDATE_IN_PROGRESS", "1");
    vi.stubEnv(result, path);
    vi.stubEnv(proof, "{}");
    bridge.mockResolvedValue(false);
    await expect(prepareDoctorCliStartup(argv, { json: false })).rejects.toThrow(
      /proof|backup reuse/i,
    );
    expect(bridge).toHaveBeenCalledTimes(path === "-" ? 1 : 0);
    expect(preflight).not.toHaveBeenCalled();
  },
);
