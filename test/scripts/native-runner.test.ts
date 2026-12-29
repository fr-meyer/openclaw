import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, expect, it } from "vitest";
import { nativeSecurityIntegrationStatus } from "../../scripts/fork-release/native_security.mjs";
import {
  NATIVE_RUNNER_PROOF,
  NATIVE_SECURITY_ADAPTER,
  NATIVE_SECURITY_TEST_FILES,
  OPTIONAL_NATIVE_SECURITY_TEST_FILES,
  listNativeSecurityTests,
  nativeChildEnv,
  nativeSecurityAdapterForPath,
  nativeSecurityTargetsForPath,
} from "../../scripts/fork-release/native_tests.mjs";
import { runNodeScript } from "../helpers/run-node-script.js";

const roots: string[] = [];
const runner = new URL("../../scripts/fork-release/native_tests.mjs", import.meta.url);
const previousOwner = "test/scripts/dependency-node-suites.test.ts";
const adapter = NATIVE_SECURITY_ADAPTER;
const proof = NATIVE_RUNNER_PROOF;
const zod = "test/zod-container-bounds.test.mjs";
const a2ui = "test/a2ui-native-zod-regression.test.mjs";
const mandatory = [
  zod,
  a2ui,
  "test/discord-native-zod-regression.test.mjs",
  "test/body-parser-security.test.mjs",
  "test/msal-parent-compat.test.mjs",
  "test/undici-security.test.mjs",
];
const mcp = [
  "test/mcp-nowistay-schema-compatibility.test.mjs",
  "test/mcp-nowistay-sdk-regression.test.mjs",
] as const;

function put(root: string, name: string, body: string) {
  const file = path.join(root, name);
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, body);
  return file;
}

function fixture() {
  const root = realpathSync(mkdtempSync(path.join(tmpdir(), "native-runner-")));
  roots.push(root);
  put(root, "package.json", '{"private":true,"type":"module"}');
  return root;
}
afterEach(() => {
  for (const root of roots.splice(0)) {
    rmSync(root, { recursive: true, force: true });
  }
});
function context() {
  return {
    PATH: process.env.PATH ?? "",
    LANG: "C",
    LC_ALL: "C",
    TZ: "UTC",
    TMPDIR: tmpdir(),
    CI: "true",
  };
}

function validator(root: string) {
  const sdk = "node_modules/@modelcontextprotocol/sdk";
  put(
    root,
    sdk + "/package.json",
    JSON.stringify({
      name: "@modelcontextprotocol/sdk",
      type: "module",
      exports: { "./client/index.js": "./client/index.js" },
    }),
  );
  put(
    root,
    sdk + "/client/index.js",
    'throw Error("metadata resolution must not import SDK code");',
  );
  return put(root, sdk + "/node_modules/ajv/package.json", '{"name":"ajv","version":"8.20.0"}');
}

function member(root: string, name: string) {
  return put(
    root,
    name,
    `
    import assert from "node:assert/strict";
    import { appendFileSync } from "node:fs";
    import test from "node:test";
    test("fixture child",()=>{
      assert.equal(process.versions.bun,undefined);
      assert.equal(process.env.CI,"true");
      for(const key of ["GITHUB_TOKEN","AZURE_CLIENT_SECRET","HTTPS_PROXY","NODE_OPTIONS","MSAL_TEST_PROJECT"]) assert.equal(process.env[key],undefined);
      if (${name === a2ui}) assert.ok(process.env.A2UI_TEST_VALIDATOR_PROJECT);
      assert.notEqual(process.env.A2UI_TEST_VALIDATOR_PROJECT,"override");
      appendFileSync("children.log",${JSON.stringify(name + "\n")});
    });
  `,
  );
}
// The temporary driver tests the runner protocol with synthetic children.
// It cannot establish completion of the repository's security suites.
function inventory() {
  const root = fixture();
  put(root, proof, readFileSync(fileURLToPath(import.meta.url), "utf8"));
  put(
    root,
    adapter,
    `
    import assert from "node:assert/strict";
    import { listNativeSecurityTests, runNativeTests, NATIVE_SECURITY_ADAPTER } from ${JSON.stringify(runner.href)};
    const sourceRoot=process.cwd();
    const testFiles=listNativeSecurityTests(sourceRoot);
    const result=runNativeTests({sourceRoot,testFiles});
    assert.equal(result.status,0);
    assert.deepEqual(result.testFiles,testFiles);
    const reported = runNativeTests({sourceRoot,testFiles,completedVitestFiles:[NATIVE_SECURITY_ADAPTER]});
    assert.equal(reported.status,0);
    assert.equal(reported.coveredByAdapter,true);
    assert.deepEqual(reported.testFiles,[]);
  `,
  );
  for (const file of mandatory) {
    member(root, file);
  }
  return root;
}

function executions(root: string) {
  return readFileSync(path.join(root, "children.log"), "utf8")
    .trim()
    .split("\n")
    .toSorted((a, b) => a.localeCompare(b));
}
async function node(root: string, args: string[], signal: AbortSignal) {
  const result = await runNodeScript(args, context(), 15_000, { cwd: root, signal });
  expect(result.error).toBeUndefined();
  return result;
}

function cli(root: string, ...args: string[]) {
  return [fileURLToPath(runner), "--source-root", root, ...args];
}

it("imports before dependency installation and maps the two shared modules precisely", async ({
  signal,
}) => {
  const root = inventory();
  expect(adapter).toBe("test/scripts/native-security.test.ts");
  expect(proof).toBe("test/scripts/native-runner.test.ts");
  for (const file of ["native_tests.mjs", "native_security.mjs"]) {
    put(root, file, readFileSync(new URL(file, runner), "utf8"));
  }
  const result = await node(
    root,
    ["--input-type=module", "-e", 'await import("./native_tests.mjs");'],
    signal,
  );
  expect(result.status, result.stderr).toBe(0);
  expect(NATIVE_SECURITY_TEST_FILES).toEqual([...mandatory, ...mcp]);
  expect(OPTIONAL_NATIVE_SECURITY_TEST_FILES).toEqual(mcp);
  for (const shared of ["native_security", "native_tests"]) {
    expect(nativeSecurityTargetsForPath("./scripts/fork-release/" + shared + ".mjs", root)).toEqual(
      [adapter, proof],
    );
  }
  for (const name of [adapter, ...mandatory, ...mcp]) {
    expect(nativeSecurityAdapterForPath(name, root)).toBe(adapter);
    expect(nativeSecurityTargetsForPath(name.replaceAll("/", "\\"), root)).toEqual([adapter]);
  }
  for (const name of [
    "scripts/docker/other.test.mjs",
    "test/unregistered.test.mjs",
    previousOwner,
  ]) {
    expect(nativeSecurityAdapterForPath(name, root)).toBeNull();
    expect(nativeSecurityTargetsForPath(name, root)).toBeNull();
  }
});

it.for([adapter, proof])(
  "refuses both mapping and completion without %s",
  async (name, { signal }) => {
    const root = inventory();
    rmSync(path.join(root, name));
    expect(() => nativeSecurityTargetsForPath(zod, root)).toThrow(/integration incomplete/);
    const result = await node(root, cli(root, "--completed-vitest", adapter, "--", zod), signal);
    expect(result.status).toBe(2);
    expect(result.stderr).toContain(name);
  },
);
it("requires every mandatory member and both MCP members when their source is present", () => {
  const root = inventory();
  expect(listNativeSecurityTests(root)).toEqual(mandatory);
  member(root, mcp[0]);
  expect(listNativeSecurityTests(root)).toEqual([...mandatory, mcp[0]]);
  put(root, "src/agents/mcp-http-tool-schema-compatibility.ts", "export {};");
  expect(nativeSecurityIntegrationStatus(root).missing).toEqual([mcp[1]]);
  expect(() => listNativeSecurityTests(root)).toThrow(/integration incomplete/);
  member(root, mcp[1]);
  expect(listNativeSecurityTests(root)).toEqual([...mandatory, ...mcp]);
  expect(nativeSecurityIntegrationStatus(root)).toMatchObject({
    interfaceComplete: true,
    qualified: false,
  });
  for (const file of mandatory) {
    rmSync(path.join(root, file));
    expect(nativeSecurityIntegrationStatus(root).missing).toEqual([file]);
    expect(() => listNativeSecurityTests(root)).toThrow(/integration incomplete/);
    member(root, file);
  }
});

it("allowlists only runner and platform context and resolves the exact SDK-owned validator lazily", () => {
  const root = fixture();
  const parent = {
    ...context(),
    GITHUB_TOKEN: "synthetic",
    AZURE_CLIENT_SECRET: "synthetic",
    HTTPS_PROXY: "synthetic",
    NODE_OPTIONS: "--require=absent",
    MSAL_TEST_PROJECT: "override",
    A2UI_TEST_VALIDATOR_PROJECT: "override",
  };
  expect(nativeChildEnv(root, [zod], parent)).toEqual(context());
  const platform = { SystemRoot: "C:\\Windows", TEMP: "C:\\Temp" };
  expect(nativeChildEnv(root, [], { ...parent, ...platform })).toEqual({
    ...context(),
    ...platform,
  });
  expect(() => nativeChildEnv(root, [], { PATH: "" })).toThrow(/PATH/);
  put(root, "node_modules/@modelcontextprotocol/sdk/package.json", '{"exports":{}}');
  expect(() => nativeChildEnv(root, [a2ui], parent)).toThrow();
  const sdkRoot = fixture();
  const manifest = validator(sdkRoot);
  expect(nativeChildEnv(sdkRoot, [a2ui], parent)).toEqual({
    ...context(),
    A2UI_TEST_VALIDATOR_PROJECT: path.dirname(manifest),
  });
  writeFileSync(manifest, '{"name":"ajv","version":"8.21.0"}');
  expect(() => nativeChildEnv(sdkRoot, [a2ui], parent)).toThrow(/frozen Ajv/);
  expect(parent.GITHUB_TOKEN).toBe("synthetic");
});

it("runs a Node child once and strips credentials, overrides and Node options", async ({
  signal,
}) => {
  const root = fixture();
  member(root, zod);
  const result = await node(
    root,
    [
      "--input-type=module",
      "-e",
      `
    import assert from "node:assert/strict";
    import {runNativeTests} from ${JSON.stringify(runner.href)};
    const testFiles=[${JSON.stringify(zod)}];
    const parentEnv={...process.env,GITHUB_TOKEN:"synthetic",AZURE_CLIENT_SECRET:"synthetic",HTTPS_PROXY:"synthetic",NODE_OPTIONS:"--require=absent",MSAL_TEST_PROJECT:"override",A2UI_TEST_VALIDATOR_PROJECT:"override"};
    const result=runNativeTests({sourceRoot:process.cwd(),testFiles:[...testFiles,...testFiles],parentEnv});
    assert.equal(result.status,0);
    assert.deepEqual(result.testFiles,testFiles);
    assert.equal(result.coveredByAdapter,false);
  `,
    ],
    signal,
  );
  expect(result.status, result.stdout + result.stderr).toBe(0);
  expect(executions(root)).toEqual([zod]);
});

it("propagates a real child failure and rejects empty, missing and out-of-root selections", async ({
  signal,
}) => {
  const root = fixture();
  put(
    root,
    zod,
    'import test from "node:test"; test("runner failure",()=>{throw Error("synthetic regression")});',
  );
  const failure = await node(root, cli(root, "--", zod), signal);
  expect(failure.status).toBe(1);
  expect(failure.stdout + failure.stderr).toContain("synthetic regression");
  const outside = fixture();
  member(outside, zod);
  symlinkSync(outside, path.join(root, "outside"), "junction");
  for (const [name, message] of [
    ["", /No native/],
    ["../outside.test.mjs", /Invalid/],
    ["missing.test.mjs", /ENOENT/],
    ["outside/" + zod, /inside/],
  ] as const) {
    const result = await node(root, cli(root, "--", ...(name ? [name] : [])), signal);
    expect(result.status, result.stderr).toBe(2);
    expect(result.stderr).toMatch(message);
  }
});

it("honors only the named completion report, preserves unrelated work and rechecks inventory", async ({
  signal,
}) => {
  const root = inventory();
  validator(root);
  for (const file of mcp) {
    member(root, file);
  }
  const first = await node(root, [adapter], signal);
  expect(first.status, first.stdout + first.stderr).toBe(0);
  const expected = [...mandatory, ...mcp].toSorted((a, b) => a.localeCompare(b));
  expect(executions(root)).toEqual(expected);
  const completed = ["--completed-vitest", adapter, "--"];
  const covered = await node(root, cli(root, ...completed, ...expected), signal);
  expect(covered.status, covered.stderr).toBe(0);
  expect(covered.stdout).toBe("");
  expect(executions(root)).toEqual(expected);
  const other = "scripts/docker/other.test.mjs";
  member(root, other);
  const mixed = await node(root, cli(root, ...completed, zod, other), signal);
  expect(mixed.status, mixed.stderr).toBe(0);
  expect(executions(root)).toEqual([...expected, other].toSorted((a, b) => a.localeCompare(b)));
  const different = await node(
    root,
    cli(root, "--completed-vitest", previousOwner, "--", zod),
    signal,
  );
  expect(different.status, different.stderr).toBe(0);
  expect(executions(root)).toEqual(
    [...expected, other, zod].toSorted((a, b) => a.localeCompare(b)),
  );
  rmSync(path.join(root, a2ui));
  const missing = await node(root, cli(root, ...completed, zod), signal);
  expect(missing.status).toBe(2);
  expect(missing.stderr).toContain(a2ui);
}, 30_000);
