import { getHealthCheck, type HealthCheckContext } from "openclaw/plugin-sdk/health";
import { expect, it } from "vitest";
import policyPlugin from "../index.js";
import { CHECK_IDS } from "./doctor/check-ids.js";
import { policyChecksEnabled, policySettings } from "./doctor/policy-runtime.js";

it("keeps legacy Policy CLI and Doctor enabled without registering a typed hook", () => {
  const legacyEntry = { enabled: true, config: { enabled: true } };
  const cfg = { plugins: { entries: { policy: legacyEntry } } };
  const doctorContext: HealthCheckContext = {
    mode: "lint",
    runtime: {
      log() {},
      error() {},
      exit() {},
    },
    cfg,
  };
  const commands: string[] = [];
  const api: Pick<
    Parameters<typeof policyPlugin.register>[0],
    "config" | "pluginConfig" | "registerCli" | "on"
  > = {
    config: cfg,
    pluginConfig: legacyEntry.config,
    registerCli(_load, registration) {
      commands.push(...(registration?.descriptors ?? []).map(({ name }) => name));
    },
    on() {
      throw new Error("Legacy Policy registration unexpectedly added a typed hook");
    },
  };
  policyPlugin.register(api as Parameters<typeof policyPlugin.register>[0]);

  expect(commands).toEqual(["policy"]);
  expect(getHealthCheck(CHECK_IDS.policyMissingFile)?.source).toBe("policy");
  expect(policyChecksEnabled(doctorContext, policySettings(doctorContext))).toBe(true);
});
