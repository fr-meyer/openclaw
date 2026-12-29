// Historical package behavior and the current consumer are separate mandatory checks.
// Keep the 10.5 fixture out of the application dependency graph.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Check } from "typebox/value";
import "../scripts/tsx.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const validator = process.env.A2UI_TEST_VALIDATOR_PROJECT;
const archive = path.join(root, "test/fixtures/a2ui-10.5/catalog.mjs");
/** @param {string} file */
function digest(file) {
  return createHash("sha256").update(readFileSync(file)).digest("hex");
}
/**
 * @param {string[]} args
 * @param {Record<string,string>} extra
 */
function run(args, extra) {
  const result = spawnSync(process.execPath, args, {
    cwd: root,
    encoding: "utf8",
    timeout: 20000,
    maxBuffer: 128 * 1024,
    env: {
      PATH: process.env.PATH,
      LANG: "C",
      LC_ALL: "C",
      TZ: "UTC",
      TMPDIR: process.env.TMPDIR,
      TSX_DISABLE_CACHE: "1",
      NODE_DISABLE_COMPILE_CACHE: "1",
      ...extra,
    },
  });
  assert.ifError(result.error);
  assert.equal(result.signal, null);
  assert.equal(result.status, 0, result.stderr.slice(0, 2048));
  return JSON.parse(result.stdout.trim());
}

test("12.12 keeps the retired catalogs out of the application and Canvas manifests", () => {
  for (const name of ["package.json", "extensions/canvas/package.json", "ui/package.json"]) {
    const manifest = JSON.parse(readFileSync(path.join(root, name), "utf8"));
    for (const field of [
      "dependencies",
      "devDependencies",
      "optionalDependencies",
      "peerDependencies",
    ]) {
      for (const pkg of ["@a2ui/web_core", "@a2ui/lit"]) {
        assert.equal(manifest[field]?.[pkg], undefined);
      }
    }
  }
});

test("12.12 validates supported and retired board envelopes locally and by external schema reference", async () => {
  assert.ok(validator, "Use the native runner to resolve the frozen Ajv validator");
  const requireValidator = createRequire(path.join(validator, "package.json"));
  assert.equal(requireValidator("ajv/package.json").version, "8.20.0");
  const Ajv = requireValidator("ajv/dist/2020.js").default;
  const { BoardWidgetPutParamsSchema } =
    await import("../packages/gateway-protocol/src/schema/board.ts");
  const schema = structuredClone(BoardWidgetPutParamsSchema);
  const uri = "urn:openclaw:test:widget-put";
  const validate = new Ajv({ strict: false, allErrors: true })
    .addSchema(schema, uri)
    .compile({ $ref: uri });
  const samples = [
    [{ kind: "html", html: "<p>Ready</p>" }, true],
    [{ kind: "plugin", pluginKind: "session:report", props: { blocks: [] } }, true],
    [{ kind: "plugin", pluginKind: "canvas:a2ui", props: { source: "{}" } }, true],
    [{ kind: "registered", contentKind: "a2ui", source: "{}" }, true],
    [{ kind: "a2ui", source: "{}" }, false],
    [{ kind: "registered", contentKind: "a2ui" }, false],
    [{ kind: "plugin", pluginKind: "canvas:a2ui", source: "{}" }, false],
    [{ kind: "html", html: "ok", contentKind: "a2ui" }, false],
  ];
  for (const [content, accepted] of samples) {
    const request = { sessionKey: "agent:example:test", name: "status", content };
    assert.equal(Check(BoardWidgetPutParamsSchema, request), accepted);
    assert.equal(validate(request), accepted);
  }
});

test("12.12 enforces report and retirement boundaries with string compilation disabled", () => {
  const result = run(
    ["--disallow-code-generation-from-strings", "test/fixtures/boards/current-report.mjs"],
    {},
  );
  assert.deepEqual(result, { validVariants: 5, nestedLimits: 5, boardRevision: 1 });
});

// Hash the isolated flat installation after applying the three original patches.
// The fixture builder verifies each tarball and patch input independently.
/** @param {string} project */
function verifyInstalledPackages(project) {
  const modules = path.join(project, "node_modules");
  assert.ok(lstatSync(modules).isDirectory());
  const pending = [modules];
  const files = [];
  let bytes = 0;
  while (pending.length) {
    const directory = pending.pop();
    assert.ok(directory);
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      const full = path.join(directory, entry.name);
      if (entry.isDirectory()) {
        pending.push(full);
        continue;
      }
      assert.ok(entry.isFile(), "Only regular files are allowed in the isolated catalog");
      bytes += lstatSync(full).size;
      assert.ok(bytes <= 16961428, "Historical package contents changed");
      files.push(path.relative(modules, full).split(path.sep).join("/"));
    }
  }
  assert.equal(files.length, 3328);
  const hash = createHash("sha256");
  for (const file of files.toSorted()) {
    hash.update(file + "\0" + digest(path.join(modules, file)) + "\n");
  }
  assert.equal(
    hash.digest("hex"),
    "f3f943b679efe71ea6f50442bc69bacac68dbf4352ce14712ff5e8771f6620a4",
    "Historical package contents changed",
  );
}

test("10.5 requires the original patched 0.12.0 catalog and independent reference validator", async () => {
  assert.equal(digest(archive), "3f077772eca915629b174fff1c9083dd6078b7d7a46455d0393b191a8ba5ccf0");
  assert.ok(validator, "Use the native runner to resolve the frozen Ajv validator");
  const fixtureRoot = path.join(root, "node_modules/.openclaw-test-fixtures/a2ui-10.5");
  if (process.env.CI === "true" && !existsSync(fixtureRoot)) {
    execFileSync("python3", ["-ISB", "test/fixtures/a2ui-10.5/prepare.py"], {
      cwd: root,
      timeout: 45_000,
      env: {
        PATH: process.env.PATH,
        SystemRoot: process.env.SystemRoot,
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_CONFIG_GLOBAL: process.platform === "win32" ? "NUL" : "/dev/null",
      },
    });
  }
  assert.ok(existsSync(fixtureRoot), "Required isolated 10.5 catalog installation is absent");
  const project = realpathSync(fixtureRoot);
  const fixtures = [
    ["package.json", "d710a29089d273e1fd7395447ce7af29a01a0c47238c3b23993d68549b4ee06f"],
    ["pnpm-lock.yaml", "251877f1497a222979df6b166212da1a3c61c3e45426a9bb22bb04d86b5063ed"],
    ["pnpm-workspace.yaml", "d34dce5064d8114504da5acf0b430f64a51033a907fd1490d3c60ca1233ea78c"],
    [
      "patches/@a2ui__web_core@0.12.0.patch",
      "37c06a8d997b50dc9127c55c23176f0b722455d7a0fa223bcdea3013b738f583",
    ],
    [
      "patches/@a2ui__lit@0.12.0.patch",
      "1cc07844aae2cd1a6ebe80bdb5feb1aedf89f84f0c74bcd170cc4d34046b6fcd",
    ],
    ["patches/zod@4.6.6.patch", "9fe4b383c96309498941cafec0f003951e8c68447c668202dc6f122cc4029be2"],
  ];
  for (const [name, hash] of fixtures) {
    assert.equal(digest(path.join(project, name)), hash);
  }
  verifyInstalledPackages(project);
  const local = createRequire(path.join(project, "package.json"));
  for (const pkg of ["@a2ui/web_core", "@a2ui/lit"]) {
    const entry = realpathSync(local.resolve(pkg + "/v0_9"));
    const manifest = JSON.parse(
      readFileSync(path.join(project, "node_modules", pkg, "package.json"), "utf8"),
    );
    assert.equal(manifest.name, pkg);
    assert.equal(manifest.version, "0.12.0");
    const consumer = createRequire(entry);
    const zod = realpathSync(consumer.resolve("zod/package.json"));
    for (const file of [entry, zod]) {
      assert.ok(file.startsWith(project + path.sep), "Legacy packages must be isolated");
    }
    assert.equal(consumer("zod/package.json").version, "4.6.6");
  }
  // The archived catalog calls Zod v4. The archived patch independently
  // changes the v3 compatibility entry points under that same installation.
  const zodRoot = path.dirname(local.resolve("zod/package.json"));
  const esm = await import(pathToFileURL(path.join(zodRoot, "v3/index.js")).href);
  for (const z of [esm, local("zod/v3")]) {
    let visited = 0;
    const leaf = z.string().superRefine(() => {
      visited += 1;
    });
    const tooMany = ["a", "b"];
    assert.equal(z.array(leaf).max(1).safeParse(tooMany).success, false);
    assert.equal(z.array(leaf).length(1).safeParse(tooMany).success, false);
    assert.equal(z.set(leaf).max(1).safeParse(new Set(tooMany)).success, false);
    assert.equal(visited, 0);
    assert.deepEqual(z.array(leaf).max(1).parse(["a"]), ["a"]);
    assert.equal(visited, 1);
  }
  const summary = run([archive], {
    A2UI_TEST_PROJECT: project,
    A2UI_TEST_VALIDATOR_PROJECT: validator,
  });
  assert.deepEqual(summary, {
    version: "0.12.0",
    zod: "4.6.6",
    catalogComponents: 18,
    catalogFunctions: 14,
    litReactiveBinding: "passed",
    legacySchema: "passed",
    nativeBoundedCollection: "passed",
    strictCsp: { dynamicCompilationAvailable: false, compilationAttempts: 0 },
    qualification: "package-level synthetic, no browser render or application image claim",
    externalCatalogReferenceValidation: "passed",
  });
});
