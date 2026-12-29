#!/usr/bin/env node

import { createHash } from "node:crypto";
import { copyFile, mkdir, readFile, lstat, writeFile } from "node:fs/promises";
import { basename, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const PACKAGE_NAME = "mergeguez-pr-lifecycle";
const SOURCE_PATH = `scripts/docker/runtime-plugins/${PACKAGE_NAME}`;
const ARCHIVE = Object.freeze({
  "README.md": "3cbbfb55c6da4b0e665f291d2ab4057a3af17dae4a23f04708ba749038e7c358",
  "index.mjs": "bb9096ec84a7047b016e4a4fedfce8e74be09d5253cd1391f1526ed83560c145",
  "openclaw.plugin.json": "7e59281147e003e735b63f2bc35aacfda065ccd27b37a62b6dcb46bb99a9f3b1",
  "package.json": "25dd78b7559c6e32cc94658eea299c2db16999bb10991da86ac88c5ec520a97c",
  "src/controller.mjs": "378c1a80618b93c0c6721bd71a6fe846d5b08d21eb90b6eeeac53621cae2a648",
  "src/http.mjs": "4561d649093cb3ba50f0e971c908eb949a4e1671bba1b12a550b689b17276498",
  "src/runtime-pin-transition.mjs":
    "23439a97aef32297b4c3d245ec3944991da0c65b0a98f85fd87748689740a092",
  "src/runtime.mjs": "a14051c7000ecfc4320bdae503d4d9f7d87aa93af99c9013767a952e09e3d907",
});
const PACKAGE_FILES = Object.keys(ARCHIVE);
const MANIFEST_NAME = "publisher-source.json";
const SCHEMA = "openclaw-current-publisher-image-package-v1";

function sha256(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function parseArgs(argv) {
  const args = new Map();
  for (let index = 0; index < argv.length; index += 2) {
    const flag = argv[index];
    const value = argv[index + 1];
    if (!flag?.startsWith("--") || value === undefined || args.has(flag)) {
      throw new Error("Expected unique --flag value pairs");
    }
    args.set(flag, value);
  }
  return args;
}

async function regularBytes(path) {
  const stat = await lstat(path);
  if (!stat.isFile() || stat.isSymbolicLink()) {
    throw new Error(`Publisher input must be a regular file: ${path}`);
  }
  return readFile(path);
}

async function packageHashes(source) {
  for (const dir of [source, join(source, "src")]) {
    if (!(await lstat(dir)).isDirectory()) {
      throw new Error("Publisher input directory must be a regular directory");
    }
  }
  const files = {};
  for (const file of PACKAGE_FILES) {
    files[file] = sha256(await regularBytes(join(source, file)));
    if (files[file] !== ARCHIVE[file]) {
      throw new Error(`Publisher package SHA-256 mismatch: ${file}`);
    }
  }
  return files;
}

function assertCommit(commit) {
  if (commit !== "" && !/^[0-9a-f]{40}$/.test(commit)) {
    throw new Error("Source commit must be an exact lowercase 40-character Git SHA or empty");
  }
}

async function stage(args) {
  if ([...args.keys()].some((key) => !["--source", "--out", "--commit"].includes(key))) {
    throw new Error("Unknown publisher package operation");
  }
  const source = resolve(args.get("--source") ?? SOURCE_PATH);
  const out = resolve(args.get("--out") ?? "");
  const commit = args.get("--commit");
  if (!args.has("--out") || commit === undefined) {
    throw new Error("Stage requires --source, --out, and --commit (empty is unbound)");
  }
  assertCommit(commit);
  const packageJson = JSON.parse(await regularBytes(join(source, "package.json")));
  if (packageJson.name !== "@fr-meyer/openclaw-mergeguez-pr-lifecycle") {
    throw new Error("Unexpected publisher package identity");
  }
  const files = await packageHashes(source);
  await mkdir(out);
  await mkdir(join(out, PACKAGE_NAME));
  await mkdir(join(out, PACKAGE_NAME, "src"));
  for (const file of PACKAGE_FILES) {
    await copyFile(join(source, file), join(out, PACKAGE_NAME, file));
  }
  const manifest = {
    schema: SCHEMA,
    sourceCommit: commit || null,
    sourcePath: SOURCE_PATH,
    packageName: packageJson.name,
    packageVersion: packageJson.version,
    files,
  };
  await writeFile(join(out, MANIFEST_NAME), `${JSON.stringify(manifest, null, 2)}\n`);
  await copyFile(new URL(import.meta.url), join(out, "verify-package.mjs"));
  await verify(out);
  process.stdout.write(`${JSON.stringify(manifest)}\n`);
}

async function verify(out) {
  const manifest = JSON.parse(await regularBytes(join(out, MANIFEST_NAME)));
  if (
    manifest.schema !== SCHEMA ||
    manifest.sourcePath !== SOURCE_PATH ||
    manifest.packageName !== "@fr-meyer/openclaw-mergeguez-pr-lifecycle" ||
    manifest.packageVersion !== "0.1.1" ||
    Object.keys(manifest.files).join("\n") !== PACKAGE_FILES.join("\n")
  ) {
    throw new Error("Publisher package manifest contract mismatch");
  }
  if (manifest.sourceCommit !== null) {
    assertCommit(manifest.sourceCommit);
  }
  const actual = await packageHashes(join(out, PACKAGE_NAME));
  for (const file of PACKAGE_FILES) {
    if (actual[file] !== manifest.files[file]) {
      throw new Error(`Publisher package SHA-256 mismatch: ${file}`);
    }
  }
  const packageJson = JSON.parse(await regularBytes(join(out, PACKAGE_NAME, "package.json")));
  if (
    packageJson.name !== manifest.packageName ||
    packageJson.version !== manifest.packageVersion
  ) {
    throw new Error("Publisher package identity mismatch");
  }
  return manifest;
}

async function installedOwner(sourceCommit) {
  assertCommit(sourceCommit);
  const manifest = await verify(fileURLToPath(new URL(".", import.meta.url)));
  if (manifest.sourceCommit !== (sourceCommit || null)) {
    throw new Error("Publisher release revision mismatch");
  }
  const owner = await import(new URL("../dist/config/publisher-pin-config.js", import.meta.url));
  const port = await owner.loadPublisherPinConfigMutation();
  if (
    port.CONFIG_MUTATION_CAPABILITIES?.requireDurableBackup !== 1 ||
    typeof port.readConfigFileSnapshotForWrite !== "function" ||
    typeof port.mutateConfigFile !== "function"
  ) {
    throw new Error("Publisher release requires the internal durable backup writer");
  }
  return port;
}

export async function createPublisherPinTransition({ authority, sourceCommit }) {
  if (!sourceCommit || typeof authority?.assertCurrent !== "function") {
    throw new Error("Publisher release owner and source revision required");
  }
  const port = await installedOwner(sourceCommit);
  const entry = new URL("./mergeguez-pr-lifecycle/src/runtime-pin-transition.mjs", import.meta.url);
  const { createInstalledPublisherPinTransition } = await import(entry);
  return createInstalledPublisherPinTransition({ authority, loadConfigMutation: () => port });
}

if (import.meta.main) {
  try {
    const args = parseArgs(process.argv.slice(2));
    if (args.has("--verify") && args.size === 1) {
      const { sourceCommit } = await verify(resolve(args.get("--verify")));
      process.stdout.write(`${JSON.stringify({ verified: true, sourceCommit })}\n`);
    } else if (args.has("--verify-installed") && args.size === 1) {
      await installedOwner(args.get("--verify-installed"));
    } else {
      await stage(args);
    }
  } catch (error) {
    process.stderr.write(`${basename(process.argv[1])}: ${error.message}\n`);
    process.exitCode = 1;
  }
}
