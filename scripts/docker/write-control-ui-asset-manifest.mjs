#!/usr/bin/env node
// Docker's source route finishes compression and prunes maps before taking
// this inventory. An installed image must never regenerate its own evidence.
import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const ui = join("dist", "control-ui");
const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const assets = [];
const generation = createHash("sha256");
let visited = 0;
let total = 0;
const manifestLimit = 2 * 1024 * 1024;

function directory(name) {
  if (!lstatSync(name).isDirectory()) {
    throw new Error("Expected a real Control UI directory.");
  }
}

function read(name, limit) {
  const file = join(ui, name);
  const stat = lstatSync(file);
  if (!stat.isFile() || stat.size > limit) {
    throw new Error("Invalid Control UI build file.");
  }
  const bytes = readFileSync(file);
  if (bytes.length !== stat.size) {
    throw new Error("Control UI build file changed.");
  }
  return bytes;
}

function visit(dir, depth) {
  const path = join(ui, dir);
  directory(path);
  for (const name of readdirSync(path).toSorted()) {
    if (++visited > 8192 || depth > 16 || name.includes("\\") || /[\r\n]/u.test(name)) {
      throw new Error("Invalid or excessive Control UI build inventory.");
    }
    const file = dir + "/" + name;
    const stat = lstatSync(join(ui, file));
    if (stat.isDirectory()) {
      visit(file, depth + 1);
      continue;
    }
    if (!stat.isFile()) {
      throw new Error("Unexpected Control UI entry.");
    }
    if (name.endsWith(".map")) {
      continue;
    }
    if (assets.length >= 4096) {
      throw new Error("Too many Control UI assets.");
    }
    const bytes = read(file, 96 * 1024 * 1024 - total);
    total += bytes.length;
    const sha256 = hash(bytes);
    assets.push({ path: file, size: bytes.length, sha256 });
    generation.update(file + "\0" + bytes.length + "\0" + sha256 + "\n");
  }
}

directory("dist");
directory(ui);
visit("assets", 1);
const html = read("index.html", manifestLimit).toString("utf8");
const references = [...html.matchAll(/\b(?:src|href)=["']([^"']+)["']/gu)]
  .map((match) => match[1].replace(/^(?:\.\/|\/)/u, "").split(/[?#]/u)[0])
  .filter((path) => path.startsWith("assets/"));
const paths = new Set(assets.map((entry) => entry.path));
if (
  !references.some((path) => path.endsWith(".js")) ||
  !references.every((path) => paths.has(path))
) {
  throw new Error("Unresolved built Control UI references.");
}
const manifest =
  JSON.stringify({ version: 1, generation: generation.digest("hex"), assets }) + "\n";
if (Buffer.byteLength(manifest) > manifestLimit) {
  throw new Error("Control UI inventory exceeds the manifest limit.");
}
writeFileSync(join(ui, "asset-manifest.json"), manifest, { flag: "wx", mode: 0o644 });
