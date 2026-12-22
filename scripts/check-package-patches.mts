#!/usr/bin/env node

// Guards pnpm package patches against unapproved additions.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { asRecord } from "@openclaw/normalization-core/record-coerce";
import YAML from "yaml";
import { pnpmLockfileDocuments } from "./lib/pnpm-lockfile-documents.mjs";
import { runAsScript } from "./lib/ts-guard-utils.mts";

const ALLOWED_PATCHED_DEPENDENCIES = new Map([
  ["@discord/embedded-app-sdk@2.5.0", "patches/@discord__embedded-app-sdk@2.5.0.patch"],
  ["acorn@8.19.0", "patches/acorn@8.19.0.patch"],
  ["@homebridge/ciao@1.3.12", "patches/@homebridge__ciao@1.3.12.patch"],
  ["proper-lockfile@4.1.2", "patches/proper-lockfile@4.1.2.patch"],
  ["@clawdbot/lobster@2026.10.1", "patches/@clawdbot__lobster@2026.10.1.patch"],
  ["@shinyoshiaki/binary-data@0.6.1", "patches/@shinyoshiaki__binary-data@0.6.1.patch"],
  ["playwright-core@1.64.1", "patches/playwright-core@1.64.1.patch"],
  ["minizlib@3.1.0", "patches/minizlib@3.1.0.patch"],
  ["chrome-devtools-mcp@1.12.0", "patches/chrome-devtools-mcp@1.12.0.patch"],
  ["@novnc/novnc@1.7.0", "patches/@novnc__novnc@1.7.0.patch"],
  ["vitest@5.0.5", "patches/vitest@5.0.5.patch"],
  ["tinyglobby@0.2.17", "patches/tinyglobby@0.2.17.patch"],
  ["baileys@7.0.0-rc14", "patches/baileys@7.0.0-rc14.patch"],
  ["matrix-js-sdk@44.0.0", "patches/matrix-js-sdk@44.0.0.patch"],
  ["ghostty-web@0.4.0", "patches/ghostty-web@0.4.0.patch"],
]);

const ALLOWED_PATCH_FILES = new Set(["patches/.gitkeep", ...ALLOWED_PATCHED_DEPENDENCIES.values()]);

// Only the reviewed bytes qualify. A package name or lock entry alone is insufficient.
const REQUIRED_PATCHES = [
  {
    specifier: "@openclaw/crabline@0.2.1",
    file: "patches/@openclaw__crabline@0.2.1.patch",
    sha256: "87093d75728e71110a39bd4729df86642a7974ebbbd2155fec2e074ce9a90f3d",
  },
  {
    specifier: "zod@4.6.7",
    file: "patches/zod@4.6.7.patch",
    sha256: "9fe4b383c96309498941cafec0f003951e8c68447c668202dc6f122cc4029be2",
  },
] as const;

type PackagePatchViolation = { file: string; kind: string; detail: string };

function listTrackedFiles(cwd: string, patterns: string[]) {
  return execFileSync("git", ["ls-files", "-z", "--", ...patterns], {
    cwd,
    encoding: "utf8",
  })
    .split("\0")
    .filter(Boolean)
    .toSorted((left, right) => left.localeCompare(right));
}

function readRecordFile(cwd: string, relativePath: string, parse: (source: string) => unknown) {
  const filePath = path.join(cwd, relativePath);
  if (!fs.existsSync(filePath)) {
    return {};
  }
  return asRecord(parse(fs.readFileSync(filePath, "utf8")));
}

function collectPatchedDependencyViolations(
  file: string,
  patchedDependencies: unknown,
  violations: PackagePatchViolation[],
  verified?: ReadonlyMap<string, string>,
) {
  for (const [specifier, patchPathOrHash] of Object.entries(asRecord(patchedDependencies))) {
    const legacy =
      file === "pnpm-lock.yaml"
        ? ALLOWED_PATCHED_DEPENDENCIES.has(specifier)
        : ALLOWED_PATCHED_DEPENDENCIES.get(specifier) === patchPathOrHash;
    if (legacy || verified?.has(specifier)) {
      continue;
    }
    violations.push({
      file,
      kind: "patchedDependency",
      detail: `${specifier} -> ${String(patchPathOrHash)}`,
    });
  }
}

function matchesTrackedPatch(cwd: string, file: string, sha256: string) {
  const location = path.join(cwd, file);
  if (
    !fs.lstatSync(path.dirname(location), { throwIfNoEntry: false })?.isDirectory() ||
    !fs.lstatSync(location, { throwIfNoEntry: false })?.isFile()
  ) {
    return false;
  }
  const stage = execFileSync("git", ["ls-files", "--stage", "-z", "--", file], {
    cwd,
    encoding: "utf8",
  });
  // Only a single regular stage-0 entry can qualify. Check the index and the working copy.
  if (
    !stage.startsWith("100644 ") ||
    !stage.endsWith(` 0\t${file}\0`) ||
    stage.indexOf("\0") !== stage.length - 1
  ) {
    return false;
  }
  const indexed = execFileSync("git", ["cat-file", "blob", `:${file}`], { cwd });
  return (
    createHash("sha256").update(indexed).digest("hex") === sha256 &&
    indexed.equals(fs.readFileSync(location))
  );
}

function readPatchRegistrations(cwd: string) {
  const workspace = readRecordFile(cwd, "pnpm-workspace.yaml", YAML.parse);
  const lockPath = path.join(cwd, "pnpm-lock.yaml");
  const documents = fs.existsSync(lockPath)
    ? pnpmLockfileDocuments(fs.readFileSync(lockPath, "utf8"))
    : { environment: null, dependencies: "" };
  // YAML.parse rejects duplicate mapping keys. Keep the two lock documents separate.
  function registrations(document: string | null): Record<string, unknown> {
    return document === null ? {} : asRecord(asRecord(YAML.parse(document)).patchedDependencies);
  }
  return {
    workspace: asRecord(workspace.patchedDependencies),
    environment: registrations(documents.environment),
    dependencies: registrations(documents.dependencies),
  };
}

function collectPackageJsonPatchViolations(cwd: string, violations: PackagePatchViolation[]) {
  for (const relativePath of listTrackedFiles(cwd, ["*package.json"])) {
    const packageJson = readRecordFile(cwd, relativePath, JSON.parse);
    const patchedDependencies = asRecord(asRecord(packageJson.pnpm).patchedDependencies);
    for (const [specifier, patchPath] of Object.entries(patchedDependencies)) {
      violations.push({
        file: relativePath,
        kind: "packageJsonPatchedDependency",
        detail: `${specifier} -> ${String(patchPath)}`,
      });
    }
  }
}

function collectPatchFileViolations(
  cwd: string,
  violations: PackagePatchViolation[],
  verifiedFiles: ReadonlySet<string>,
) {
  for (const relativePath of listTrackedFiles(cwd, ["*.patch"])) {
    if (!fs.existsSync(path.join(cwd, relativePath))) {
      continue;
    }
    if (ALLOWED_PATCH_FILES.has(relativePath) || verifiedFiles.has(relativePath)) {
      continue;
    }
    violations.push({
      file: relativePath,
      kind: "patchFile",
      detail: "new package patch file",
    });
  }
}

export function collectPackagePatchViolations(cwd = process.cwd()) {
  const violations: PackagePatchViolation[] = [];
  const { workspace, environment, dependencies } = readPatchRegistrations(cwd);
  const verified = new Map<string, string>();
  for (const { specifier, file, sha256 } of REQUIRED_PATCHES) {
    if (
      workspace[specifier] === file &&
      !Object.hasOwn(environment, specifier) &&
      dependencies[specifier] === sha256 &&
      matchesTrackedPatch(cwd, file, sha256)
    ) {
      verified.set(specifier, file);
    }
  }

  collectPatchedDependencyViolations("pnpm-workspace.yaml", workspace, violations, verified);
  collectPatchedDependencyViolations("pnpm-lock.yaml", environment, violations);
  collectPatchedDependencyViolations("pnpm-lock.yaml", dependencies, violations, verified);
  collectPackageJsonPatchViolations(cwd, violations);
  collectPatchFileViolations(cwd, violations, new Set(verified.values()));

  // Report unapproved inputs first, preserving existing diagnostics. Dropping every
  // reference to a required patch must also fail, even when no input was rejected.
  if (violations.length === 0) {
    for (const { specifier } of REQUIRED_PATCHES) {
      if (!verified.has(specifier)) {
        violations.push({
          file: "pnpm-workspace.yaml",
          kind: "patchedDependency",
          detail: `missing required patch: ${specifier}`,
        });
      }
    }
  }
  return violations;
}

export async function main() {
  const violations = collectPackagePatchViolations();
  if (violations.length === 0) {
    process.stdout.write(
      `PASS package patch guard: no new pnpm patches; ${ALLOWED_PATCHED_DEPENDENCIES.size + REQUIRED_PATCHES.length} approved patches allowlisted.\n`,
    );
    return;
  }

  console.error(
    "FAIL package patch guard: new pnpm package patches are not allowed. Upstream the fix, publish a new package version, then bump the dependency instead.",
  );
  for (const violation of violations) {
    console.error(`- ${violation.file}: ${violation.kind}: ${violation.detail}`);
  }
  process.exitCode = 1;
}

runAsScript(import.meta.url, main);
