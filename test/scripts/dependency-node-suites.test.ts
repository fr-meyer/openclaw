import { expect, it } from "vitest";
import { dependencyNodeSuites } from "../helpers/dependency-node-suites.js";
import { runNodeScript } from "../helpers/run-node-script.js";

it.for(dependencyNodeSuites)("runs the native dependency suite %s", async (suite, { signal }) => {
  const loader =
    suite === "test/mcp-nowistay-sdk-regression.test.mjs" ? ["--import", "./scripts/tsx.mjs"] : [];
  const { error, status, stdout, stderr } = await runNodeScript(
    [...loader, "--test", "--test-reporter=tap", suite],
    {
      PATH: process.env.PATH,
      SystemRoot: process.env.SystemRoot,
      TMPDIR: process.env.TMPDIR,
      TEMP: process.env.TEMP,
      TMP: process.env.TMP,
    },
    undefined,
    { signal },
  );
  if (error) {
    throw error;
  }
  expect(status, stdout + stderr).toBe(0);
  expect(stdout).toMatch(/^# pass [1-9]\d*$/m);
});
