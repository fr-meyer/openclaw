import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  copyFileSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { afterEach, expect, it } from "vitest";
import { collectPackagePatchViolations } from "../../scripts/check-package-patches.mts";
import { useAutoCleanupTempDirTracker } from "../helpers/temp-dir.js";
import { createNestedGitEnv, writeJsonFile } from "../helpers/temp-repo.js";
import { fixtureFiles } from "./script-fixture-files.test-support.js";

const tempDirs = useAutoCleanupTempDirTracker(afterEach);

function writePatches(root: string, file: string, patches: readonly (readonly [string, string])[]) {
  const header = file === "pnpm-workspace.yaml" ? "packages:\n  - ." : "lockfileVersion: '9.0'";
  const rows = patches.map(([key, value]) => `  "${key}": "${value}"`);
  fixtureFiles(root).write(file, `${header}\npatchedDependencies:\n${rows.join("\n")}\n`);
}

function violation(file: string, kind: string, detail: string) {
  return { file, kind, detail };
}

function git(cwd: string, args: string[]) {
  execFileSync("git", args, { cwd, env: createNestedGitEnv() });
}

function makeRepo() {
  const dir = tempDirs.make("openclaw-package-patches-");
  git(dir, ["init", "-q", "--initial-branch=main"]);
  writeJsonFile(path.join(dir, "package.json"), { name: "fixture" });
  writeFileSync(path.join(dir, "pnpm-workspace.yaml"), "packages:\n  - .\n", "utf8");
  writeFileSync(path.join(dir, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n", "utf8");
  git(dir, ["add", "package.json", "pnpm-workspace.yaml", "pnpm-lock.yaml"]);
  return dir;
}

const identities = [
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

const workspaceRows = identities.map(({ specifier, file }) => [specifier, file] as const);
const lockRows = identities.map(({ specifier, sha256 }) => [specifier, sha256] as const);

function makeRegisteredRepo() {
  const dir = makeRepo();
  mkdirSync(path.join(dir, "patches"));
  for (const { file } of identities) {
    copyFileSync(new URL(`../../${file}`, import.meta.url), path.join(dir, file));
  }
  writePatches(dir, "pnpm-workspace.yaml", workspaceRows);
  writePatches(dir, "pnpm-lock.yaml", lockRows);
  git(dir, ["add", "pnpm-workspace.yaml", "pnpm-lock.yaml", "patches"]);
  return dir;
}

it("allows approved pnpm patches together", () => {
  const approvedPatches = [
    ["acorn@8.19.0", "patches/acorn@8.19.0.patch"],
    ["@homebridge/ciao@1.3.12", "patches/@homebridge__ciao@1.3.12.patch"],
    ["proper-lockfile@4.1.2", "patches/proper-lockfile@4.1.2.patch"],
    ["@clawdbot/lobster@2026.10.1", "patches/@clawdbot__lobster@2026.10.1.patch"],
    ["@shinyoshiaki/binary-data@0.6.1", "patches/@shinyoshiaki__binary-data@0.6.1.patch"],
    ["playwright-core@1.64.1", "patches/playwright-core@1.64.1.patch"],
    ["minizlib@3.1.0", "patches/minizlib@3.1.0.patch"],
    ["baileys@7.0.0-rc14", "patches/baileys@7.0.0-rc14.patch"],
    ["vitest@5.0.5", "patches/vitest@5.0.5.patch"],
    ["tinyglobby@0.2.17", "patches/tinyglobby@0.2.17.patch"],
    ["matrix-js-sdk@44.0.0", "patches/matrix-js-sdk@44.0.0.patch"],
    ["ghostty-web@0.4.0", "patches/ghostty-web@0.4.0.patch"],
  ] as const;
  const dir = makeRegisteredRepo();
  const hash = "a9aea1790d2c65b1ae543c77faca4119bbfb91ee3b6ca6c38d1cad4f5702ada2";
  writePatches(dir, "pnpm-workspace.yaml", [...workspaceRows, ...approvedPatches]);
  const hashes = approvedPatches.map(([specifier]) => [specifier, hash] as const);
  writePatches(dir, "pnpm-lock.yaml", [...lockRows, ...hashes]);
  for (const [, patchPath] of approvedPatches) {
    fixtureFiles(dir).write(patchPath, "diff\n");
  }
  git(dir, ["add", "pnpm-workspace.yaml", "pnpm-lock.yaml", "patches"]);

  expect(collectPackagePatchViolations(dir)).toEqual([]);
});

it.each([
  ["zod@4.6.7", "patches/zod@4.6.7.patch"],
  ["zod@4.6.6", "patches/zod@4.6.6-unreviewed.patch"],
  ["@openclaw/crabline@0.2.0", "patches/@openclaw__crabline@0.2.0.patch"],
  ["left-pad@1.3.0", "patches/left-pad@1.3.0.patch"],
  ["tar@7.5.22", "patches/tar@7.5.22.patch"],
  ["apache-arrow@21.2.0", "patches/apache-arrow@21.2.0.patch"],
  ["baileys@7.0.0-rc12", "patches/baileys@7.0.0-rc12.patch"],
  ["baileys@7.0.0-rc13", "patches/baileys@7.0.0-rc13.patch"],
  ["matrix-js-sdk@42.4.1", "patches/matrix-js-sdk@42.4.1.patch"],
  ["matrix-js-sdk@43.0.0", "patches/matrix-js-sdk@43.0.0.patch"],
  ["matrix-js-sdk@44.0.0", "patches/matrix-js-sdk@44.0.0-other.patch"],
  ["tinyglobby@0.2.16", "patches/tinyglobby@0.2.16.patch"],
  ["tinyglobby@0.2.17", "patches/tinyglobby@0.2.17-other.patch"],
])("rejects unapproved workspace patch %s -> %s", (specifier, patchPath) => {
  const dir = makeRepo();
  writePatches(dir, "pnpm-workspace.yaml", [[specifier, patchPath]]);
  fixtureFiles(dir).write(patchPath, "diff\n");
  fixtureFiles(dir).write("fixtures/fixture.patch", "diff\n");
  git(dir, ["add", "pnpm-workspace.yaml", "patches", "fixtures"]);

  expect(collectPackagePatchViolations(dir)).toEqual([
    violation("pnpm-workspace.yaml", "patchedDependency", `${specifier} -> ${patchPath}`),
    violation("fixtures/fixture.patch", "patchFile", "new package patch file"),
    violation(patchPath, "patchFile", "new package patch file"),
  ]);
});

it.each([false, true])(
  "rejects lockfile and package-local patches with toolchain metadata %s",
  (withToolchain) => {
    const dir = makeRepo();
    writeJsonFile(path.join(dir, "package.json"), {
      pnpm: { patchedDependencies: { "nested@1.0.0": "patches/nested.patch" } },
    });
    fixtureFiles(dir).write(
      "pnpm-lock.yaml",
      `${withToolchain ? "---\nlockfileVersion: '9.0'\npatchedDependencies:\n  toolchain@1.0.0: toolhash\n---\n" : ""}lockfileVersion: '9.0'
patchedDependencies:
  hidden@1.0.0: abc123
`,
    );
    git(dir, ["add", "package.json", "pnpm-lock.yaml"]);

    expect(collectPackagePatchViolations(dir)).toEqual([
      ...(withToolchain
        ? [violation("pnpm-lock.yaml", "patchedDependency", "toolchain@1.0.0 -> toolhash")]
        : []),
      violation("pnpm-lock.yaml", "patchedDependency", "hidden@1.0.0 -> abc123"),
      violation(
        "package.json",
        "packageJsonPatchedDependency",
        "nested@1.0.0 -> patches/nested.patch",
      ),
    ]);
  },
);

it.each([
  "patches/@agentclientprotocol__claude-agent-acp@0.33.1.patch",
  "packages/deleted/package.json",
])("allows deletion of tracked patch inputs: %s", (file) => {
  const dir = makeRegisteredRepo();
  writeJsonFile(path.join(dir, file), {
    pnpm: { patchedDependencies: { "deleted-only@1.0.0": "patches/deleted-only.patch" } },
  });
  git(dir, ["add", file]);
  rmSync(path.join(dir, file));

  expect(collectPackagePatchViolations(dir)).toEqual([]);
});

it("requires both registrations even when no patch files are present", () => {
  expect(collectPackagePatchViolations(makeRepo())).toEqual(
    identities.map(({ specifier }) =>
      violation("pnpm-workspace.yaml", "patchedDependency", `missing required patch: ${specifier}`),
    ),
  );
});

it("accepts exact registrations in the dependency document after the bootstrap document", () => {
  const dir = makeRegisteredRepo();
  const lock = path.join(dir, "pnpm-lock.yaml");
  writeFileSync(lock, `---\nlockfileVersion: '9.0'\n---\n${readFileSync(lock, "utf8")}`);
  expect(collectPackagePatchViolations(dir)).toEqual([]);
});

for (const { specifier, file, sha256 } of identities) {
  it.each([
    "wrong version",
    "wrong path",
    "missing workspace entry",
    "missing lock entry",
    "wrong digest",
    "bootstrap only",
    "both documents",
    "missing file",
    "untracked",
    "modified worktree",
    "modified index",
    "modified file and lock",
    "package-local",
    "symlink",
  ])(`rejects ${specifier} with %s`, (problem) => {
    const dir = makeRegisteredRepo();
    const location = path.join(dir, file);
    const lock = path.join(dir, "pnpm-lock.yaml");
    const other = lockRows.filter(([key]) => key !== specifier);
    const changed = "different bytes\n";
    switch (problem) {
      case "wrong version":
        writePatches(dir, "pnpm-workspace.yaml", [
          ...workspaceRows.filter(([key]) => key !== specifier),
          [`${specifier}-other`, file],
        ]);
        break;
      case "wrong path":
      case "missing workspace entry":
        writePatches(dir, "pnpm-workspace.yaml", [
          ...workspaceRows.filter(([key]) => key !== specifier),
          ...(problem === "wrong path" ? [[specifier, `${file}.other`] as const] : []),
        ]);
        break;
      case "missing lock entry":
        writePatches(dir, "pnpm-lock.yaml", other);
        break;
      case "wrong digest":
        writePatches(dir, "pnpm-lock.yaml", [...other, [specifier, "0".repeat(64)]]);
        break;
      case "bootstrap only":
      case "both documents": {
        if (problem === "bootstrap only") {
          writePatches(dir, "pnpm-lock.yaml", other);
        }
        const header = `---\nlockfileVersion: '9.0'\npatchedDependencies:\n  "${specifier}": ${sha256}\n---\n`;
        writeFileSync(lock, header + readFileSync(lock, "utf8"));
        break;
      }
      case "missing file":
        rmSync(location);
        break;
      case "untracked":
        git(dir, ["rm", "--cached", "--", file]);
        break;
      case "modified worktree":
        writeFileSync(location, changed);
        break;
      case "modified index":
      case "modified file and lock":
        writeFileSync(location, changed);
        git(dir, ["add", file]);
        if (problem === "modified index") {
          copyFileSync(new URL(`../../${file}`, import.meta.url), location);
        } else {
          const hash = createHash("sha256").update(changed).digest("hex");
          writePatches(dir, "pnpm-lock.yaml", [...other, [specifier, hash]]);
        }
        break;
      case "package-local":
        writeJsonFile(path.join(dir, "package.json"), {
          pnpm: { patchedDependencies: { [specifier]: file } },
        });
        break;
      case "symlink": {
        const real = path.join(dir, "real-patches");
        renameSync(path.join(dir, "patches"), real);
        symlinkSync(real, path.join(dir, "patches"), "junction");
        break;
      }
      default:
        throw new Error(problem);
    }
    expect(collectPackagePatchViolations(dir).length).toBeGreaterThan(0);
  });

  it.each(["pnpm-workspace.yaml", "pnpm-lock.yaml"])(
    `rejects duplicate ${specifier} in %s`,
    (name) => {
      const dir = makeRegisteredRepo();
      const input = path.join(dir, name);
      const value = name === "pnpm-lock.yaml" ? sha256 : file;
      writeFileSync(input, readFileSync(input, "utf8") + `  "${specifier}": "${value}"\n`);
      expect(() => collectPackagePatchViolations(dir)).toThrow(/unique|duplicate/iu);
    },
  );
}
