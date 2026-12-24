import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  createControlUiModuleKey,
  isControlUiHtmlDocumentDecoder,
} from "../../ui/config/control-ui-module-identity.ts";

const directories: string[] = [];
afterEach(() => {
  for (const directory of directories.splice(0)) {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

const basename = (id: string) =>
  id.replace(/\\/g, "/").replace(/^.*\/node_modules\//u, "node_modules/");

function installed(root: string, version: string, storeKey = `entities@${version}`) {
  const directory = path.join(root, "node_modules", ".pnpm", storeKey, "node_modules", "entities");
  fs.mkdirSync(directory, { recursive: true });
  fs.writeFileSync(
    path.join(directory, "package.json"),
    JSON.stringify({ name: "entities", version }),
  );
  return path.join(directory, "dist", "decode.js");
}

function root() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "ui-module-identity-"));
  directories.push(directory);
  return directory;
}

describe("Control UI module identity", () => {
  it("distinguishes installed package versions independently of ordering and checkout paths", () => {
    const a = root();
    const b = root();
    const old = installed(a, "8.1.0");
    const next = installed(a, "9.0.0");
    const movedOld = installed(b, "8.1.0");
    const movedNext = installed(b, "9.0.0");
    const first = createControlUiModuleKey([old, next, old], basename);
    const second = createControlUiModuleKey([movedNext, movedOld], basename);
    expect(first(old)).not.toBe(first(next));
    expect(first(old)).toBe(second(movedOld));
    expect(first(next)).toBe(second(movedNext));
    expect(createControlUiModuleKey([old, old], basename)(old)).toBe(basename(old));
  });

  it("still rejects same-version copies and identities without verifiable package metadata", () => {
    const a = root();
    const original = installed(a, "8.1.0");
    const peerCopy = installed(a, "8.1.0", "entities@8.1.0_peer-context");
    const missing = path.join(
      a,
      "node_modules",
      ".pnpm",
      "entities@9.0.0",
      "node_modules",
      "entities",
      "dist",
      "decode.js",
    );
    expect(() => createControlUiModuleKey([original, peerCopy], basename)).toThrow(
      "Ambiguous Control UI module identity",
    );
    expect(() => createControlUiModuleKey([original, missing], basename)).toThrow(
      "Ambiguous Control UI module identity",
    );
  });

  it.each(["01.2.3", "1.2.3-.", "1.2.3+..", "1.2.3-beta.01"])(
    "rejects malformed installed version %s",
    (version) => {
      const directory = root();
      const original = installed(directory, "8.1.0");
      const malformed = installed(directory, version);
      expect(() => createControlUiModuleKey([original, malformed], basename)).toThrow(
        "Ambiguous Control UI module identity",
      );
    },
  );

  it("accepts published prerelease and build metadata syntax", () => {
    const directory = root();
    const original = installed(directory, "8.1.0");
    const prerelease = installed(directory, "9.0.0-beta.2+build.5");
    const key = createControlUiModuleKey([original, prerelease], basename);
    expect(key(original)).not.toBe(key(prerelease));
  });
});

describe("Control UI HTML document decoder identity", () => {
  it("selects only a verified installed entities 9.0.0 manifest", () => {
    const directory = root();
    const markdown = installed(directory, "8.1.0");
    const html = installed(directory, "9.0.0");
    const misleadingStoreKey = installed(directory, "8.1.0", "entities@9.0.0_misleading");
    const missingManifest = path.join(
      directory,
      "node_modules",
      ".pnpm",
      "entities@9.0.0_unverified",
      "node_modules",
      "entities",
      "dist",
      "decode.js",
    );
    expect(isControlUiHtmlDocumentDecoder(html)).toBe(true);
    expect(isControlUiHtmlDocumentDecoder(`${html}?query`)).toBe(true);
    for (const id of [
      markdown,
      misleadingStoreKey,
      missingManifest,
      installed(directory, "9.0.0-rc.1"),
      installed(directory, "09.0.0"),
      path.join(directory, "node_modules", "entities", "dist", "decode.js"),
    ]) {
      expect(isControlUiHtmlDocumentDecoder(id)).toBe(false);
    }
  });
});
