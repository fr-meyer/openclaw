import { devNull } from "node:os";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { mergeguezPublisherSuites } from "../helpers/mergeguez-publisher-suites.js";
import { runNodeScript } from "../helpers/run-node-script.js";

const root = fileURLToPath(new URL("../../", import.meta.url));

// An empty Node file can report a filename-only pass. Require the reviewed case floors.
const minimumPasses = {
  "scripts/docker/package-current-publisher.test.mjs": 4,
  "scripts/docker/runtime-plugins/mergeguez-pr-lifecycle/test/capture-integrity.test.mjs": 2,
  "scripts/docker/runtime-plugins/mergeguez-pr-lifecycle/test/current-parity.test.mjs": 71,
  "scripts/docker/runtime-plugins/mergeguez-pr-lifecycle/test/runtime-pin-transition.test.mjs": 43,
} satisfies Record<(typeof mergeguezPublisherSuites)[number], number>;

it.for(mergeguezPublisherSuites)(
  "runs the Mergeguez publisher suite %s",
  async (suite, { signal }) => {
    const { error, status, stdout, stderr } = await runNodeScript(
      ["--test", "--test-reporter=tap", suite],
      {
        PATH: process.env.PATH,
        SystemRoot: process.env.SystemRoot,
        TMPDIR: process.env.TMPDIR,
        TEMP: process.env.TEMP,
        TMP: process.env.TMP,
        // The parity suite creates local Git worktrees under its own temporary root.
        GIT_CONFIG_GLOBAL: devNull,
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_TERMINAL_PROMPT: "0",
        GIT_ALLOW_PROTOCOL: "",
      },
      undefined,
      { cwd: root, signal },
    );
    expect(error).toBeUndefined();
    expect(status, stdout + stderr).toBe(0);
    const summary = [...stdout.matchAll(/^# (tests|pass|fail|cancelled|skipped|todo) (\d+)$/gmu)];
    expect(summary, stdout).toHaveLength(6);
    const counts = new Map(summary.map(([, key, value]) => [key, Number(value)] as const));
    const passed = counts.get("pass");
    expect(passed, suite).toBeGreaterThanOrEqual(minimumPasses[suite]);
    expect(counts.get("tests")).toBe(passed);
    for (const key of ["fail", "cancelled", "skipped", "todo"]) {
      expect(counts.get(key), key).toBe(0);
    }
  },
);
