import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("./package-current-publisher.mjs", import.meta.url));
const source = fileURLToPath(new URL("./runtime-plugins/mergeguez-pr-lifecycle", import.meta.url));
const commit = "a".repeat(40); // Synthetic package provenance for the staging test.

function run(...args) {
  return spawnSync(process.execPath, [script, ...args], { encoding: "utf8" });
}

void test("staged publisher binds exact source, then rejects changed image bytes", async () => {
  const root = await mkdtemp(join(tmpdir(), "openclaw-publisher-package-"));
  const out = join(root, "staged");
  try {
    const staged = run("--source", source, "--out", out, "--commit", commit);
    assert.equal(staged.status, 0, staged.stderr);
    const manifest = JSON.parse(await readFile(join(out, "publisher-source.json"), "utf8"));
    assert.equal(manifest.sourceCommit, commit);
    assert.equal(manifest.packageVersion, "0.1.1");
    assert.equal(Object.keys(manifest.files).length, 8);
    assert.match(manifest.files["src/runtime-pin-transition.mjs"], /^[a-f0-9]{64}$/);
    assert.equal(run("--verify", out).status, 0);

    const applier = join(out, "mergeguez-pr-lifecycle", "src", "runtime-pin-transition.mjs");
    const originalApplier = await readFile(applier, "utf8");
    await writeFile(applier, `${originalApplier}\n// changed after staging\n`);
    const changedApplier = run("--verify", out);
    assert.notEqual(changedApplier.status, 0);
    assert.match(changedApplier.stderr, /SHA-256 mismatch: src\/runtime-pin-transition\.mjs/);
    await writeFile(applier, originalApplier);
    assert.equal(run("--verify", out).status, 0);

    const file = join(out, "mergeguez-pr-lifecycle", "src", "runtime.mjs");
    await writeFile(file, `${await readFile(file, "utf8")}\n// changed after staging\n`);
    const changed = run("--verify", out);
    assert.notEqual(changed.status, 0);
    assert.match(changed.stderr, /SHA-256 mismatch: src\/runtime\.mjs/);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

void test("invalid source revision fails before producing a package", async () => {
  const root = await mkdtemp(join(tmpdir(), "openclaw-publisher-commit-"));
  const out = join(root, "staged");
  try {
    const result = run("--source", source, "--out", out, "--commit", "mutable-tag");
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /exact lowercase 40-character Git SHA/);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

void test("publisher staging refuses a changed source or the retired image plan", async () => {
  const root = await mkdtemp(join(tmpdir(), "openclaw-publisher-archive-"));
  try {
    const copy = join(root, "source");
    await cp(source, copy, { recursive: true });
    await writeFile(join(copy, "index.mjs"), "export default {};");
    const result = run("--source", copy, "--out", join(root, "out"), "--commit", commit);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /SHA-256 mismatch: index.mjs/);
    assert.notEqual(run("--plan-image", "true").status, 0);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

void test("release owner requires a pinned staged package and a durable backup writer", async () => {
  const root = await mkdtemp(join(tmpdir(), "openclaw-publisher-owner-"));
  const out = join(root, "runtime-plugins");
  const dist = join(root, "dist", "config");
  try {
    const result = run("--source", source, "--out", out, "--commit", commit);
    assert.equal(result.status, 0, result.stderr);
    const { createPublisherPinTransition } = await import(join(out, "verify-package.mjs"));
    const authority = { assertCurrent() {} };
    await assert.rejects(createPublisherPinTransition({ authority, sourceCommit: "" }), /required/);
    await assert.rejects(
      createPublisherPinTransition({ authority, sourceCommit: "b".repeat(40) }),
      /revision mismatch/,
    );
    await mkdir(dist, { recursive: true });
    await writeFile(
      join(dist, "publisher-pin-config.js"),
      "export async function loadPublisherPinConfigMutation() { return {}; }",
    );
    await assert.rejects(
      createPublisherPinTransition({ authority, sourceCommit: commit }),
      /durable backup writer/,
    );
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
