import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { nativeSecurityIntegrationStatus } from "../../scripts/fork-release/native_security.mjs";
import {
  NATIVE_SECURITY_ADAPTER,
  listNativeSecurityTests,
  runNativeTests,
} from "../../scripts/fork-release/native_tests.mjs";
import { dependencyNodeSuites } from "../helpers/dependency-node-suites.js";
import { runNodeScript } from "../helpers/run-node-script.js";

// Node also reports a filename-only pass when a suite registers no tests.
// Keep the reviewed case floors in sync with deliberate suite changes.
const minimumPasses = {
  "test/body-parser-security.test.mjs": 15,
  "test/canvas-widget-input-regression.test.mjs": 7,
  "test/discord-native-zod-regression.test.mjs": 10,
  "test/http-cache-semantics-compat.test.mjs": 5,
  "test/mcp-nowistay-schema-compatibility.test.mjs": 8,
  "test/mcp-nowistay-sdk-regression.test.mjs": 15,
  "test/msal-parent-compat.test.mjs": 8,
  "test/undici-security.test.mjs": 4,
  "test/zod-container-bounds.test.mjs": 4,
} satisfies Record<(typeof dependencyNodeSuites)[number], number>;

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
  expect(error).toBeUndefined();
  expect(status, stdout + stderr).toBe(0);
  expect(stdout).toMatch(/^# pass [1-9]\d*$/m);
  const passes = Number(/^# pass (\d+)$/m.exec(stdout)?.[1]);
  expect(passes, suite).toBeGreaterThanOrEqual(minimumPasses[suite]);
  expect(stdout).toMatch(/^# skipped 0$/m);
  expect(stdout).toMatch(/^# cancelled 0$/m);
  expect(stdout).toMatch(/^# todo 0$/m);
});

const root = fileURLToPath(new URL("../../", import.meta.url));
const catalog = nativeSecurityIntegrationStatus(root);
const a2ui = "test/a2ui-native-zod-regression.test.mjs";

if (!catalog.interfaceComplete) {
  it("refuses fork completion while the required A2UI catalog is absent", () => {
    expect(catalog.missing).toEqual([a2ui]);
    expect(() => listNativeSecurityTests(root)).toThrow(/integration incomplete/);
    expect(() =>
      runNativeTests({
        sourceRoot: root,
        testFiles: [dependencyNodeSuites[0]],
        completedVitestFiles: [NATIVE_SECURITY_ADAPTER],
      }),
    ).toThrow(/integration incomplete/);
  });
} else {
  it("executes the fork-only native catalog in addition to the maintained suites", () => {
    const maintained = new Set<string>(dependencyNodeSuites);
    const testFiles = listNativeSecurityTests(root).filter((name) => !maintained.has(name));
    expect(testFiles).toEqual([a2ui]);
    const fixture = new URL(
      "../../node_modules/.openclaw-test-fixtures/a2ui-10.5",
      import.meta.url,
    );
    if (process.env.CI === "true" && !existsSync(fixture)) {
      execFileSync("python3", ["-ISB", "test/fixtures/a2ui-10.5/prepare.py"], {
        cwd: root,
        timeout: 60_000,
        env: {
          PATH: process.env.PATH,
          SystemRoot: process.env.SystemRoot,
          GIT_CONFIG_NOSYSTEM: "1",
          GIT_CONFIG_GLOBAL: process.platform === "win32" ? "NUL" : "/dev/null",
        },
      });
    }
    const result = runNativeTests({ sourceRoot: root, testFiles });
    expect(result.testFiles).toEqual(testFiles);
    expect(result.status, result.error ?? result.signal ?? "native suite failed").toBe(0);
  }, 120_000);
}
