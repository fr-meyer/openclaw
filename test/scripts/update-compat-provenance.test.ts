import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { afterAll, describe, expect, it, vi } from "vitest";
import { createNativeTypeScriptParser } from "../../scripts/lib/native-typescript.mts";
import {
  recordUpdateCompatibilityRelease,
  writeUpdateCompatibilityChunks,
  type UpdateCompatibilityInventory,
} from "../../scripts/lib/update-compat-chunks.mts";
import { ModuleGraph } from "../../scripts/lib/update-compat-module-graph.mts";
import { createScriptTestHarness } from "./test-helpers.js";

type MarkerStyle = "legacy" | "simple";
const { createTempDir } = createScriptTestHarness();
const parser = createNativeTypeScriptParser();
afterAll(() => parser.close());
const owner = "src/daemon/inspect.ts";
const symbol = "findSystemGatewayServices";
const integrity = `sha512-${Buffer.alloc(64, 1).toString("base64")}`;
const header = (style: MarkerStyle, module: string) =>
  `${style === "legacy" ? "//#region" : "//"} ${module}\n`;

function write(root: string, relative: string, content: string) {
  const file = path.join(root, relative);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content);
  return file;
}

function recorded(style: MarkerStyle) {
  const root = createTempDir("compat-owner-recorded-");
  write(root, "package.json", JSON.stringify({ name: "openclaw", version: "2026.10.1" }));
  write(
    root,
    "dist/build-info.json",
    JSON.stringify({ version: "2026.10.1", buildId: "fixture-build", commit: "fixture-commit" }),
  );
  write(
    root,
    "dist/update.mjs",
    header(style, "src/cli/update-cli/update-command-service-command.ts") +
      'export async function restart() { return (await import("./inspect-abcdefgh.mjs")).findSystemGatewayServices(); }\n',
  );
  // The recorded public import resolves through a genuine alias and public reexport.
  write(
    root,
    "dist/inspect-abcdefgh.mjs",
    'export { r as findSystemGatewayServices } from "./implementation.mjs";\n',
  );
  write(
    root,
    "dist/implementation.mjs",
    header(style, owner) +
      'function findSystemGatewayServices() { return "recorded"; }\nexport { findSystemGatewayServices as r };\n',
  );
  const inventory: UpdateCompatibilityInventory = {
    schemaVersion: 1,
    releases: [recordUpdateCompatibilityRelease({ packageDir: root, integrity })],
  };
  expect(inventory.releases[0]?.chunks).toEqual([
    expect.objectContaining({
      path: "inspect-abcdefgh.mjs",
      exports: [{ exported: symbol, origin: { module: owner, symbol } }],
    }),
  ]);
  return inventory;
}

function candidate(style: MarkerStyle, source?: string) {
  const root = createTempDir("compat-owner-current-");
  write(root, owner, 'export function findSystemGatewayServices() { return "source"; }\n');
  write(
    root,
    "dist/current.mjs",
    source ??
      header(style, owner) +
        'function findSystemGatewayServices() { return "current"; }\nexport { findSystemGatewayServices as r };\n',
  );
  write(
    root,
    "dist/public.mjs",
    header(style, owner) + 'export { r as findSystemGatewayServices } from "./current.mjs";\n',
  );
  return root;
}

const combinations = [
  ["legacy", "legacy"],
  ["legacy", "simple"],
  ["simple", "legacy"],
  ["simple", "simple"],
] as const;

describe("shared recorded/current emitted provenance", () => {
  it.each(combinations)(
    "bridges %s recorded imports against %s current aliases/reexports",
    async (recordedStyle, currentStyle) => {
      const inventory = recorded(recordedStyle);
      const root = candidate(currentStyle);
      const graph = new ModuleGraph(parser);
      const current = path.join(root, "dist/current.mjs");
      const publicFile = path.join(root, "dist/public.mjs");
      expect(graph.origin(current, "r")).toEqual({ module: owner, symbol });
      expect(graph.binding(current, "r")).toEqual(graph.binding(publicFile, symbol));
      const info = graph.info(current);
      expect(graph.info(current)).toBe(info);
      expect(graph.info(current).ownerSections).toBe(info.ownerSections);
      expect(
        writeUpdateCompatibilityChunks({
          distDir: path.join(root, "dist"),
          sourceDir: root,
          inventory,
        }),
      ).toEqual(["inspect-abcdefgh.mjs"]);
      const bridge = await import(pathToFileURL(path.join(root, "dist/inspect-abcdefgh.mjs")).href);
      const actual = await import(pathToFileURL(current).href);
      expect(bridge.findSystemGatewayServices).toBe(actual.r);
      expect(bridge.findSystemGatewayServices()).toBe("current");
    },
  );

  it.each([
    ["no marker", ""],
    ["template false header", "const fake = `\n// src/daemon/inspect.ts\n`;\n"],
    ["block false header", "/*\n//#region src/daemon/inspect.ts\n*/\n"],
    ["ended legacy section", "//#region src/daemon/inspect.ts\nconst before = 1;\n//#endregion\n"],
  ])("does not record an origin from %s in an imported module", (_label, prefix) => {
    const root = createTempDir("compat-owner-recorded-refusal-");
    write(root, "package.json", JSON.stringify({ name: "openclaw", version: "2026.10.1" }));
    write(
      root,
      "dist/build-info.json",
      JSON.stringify({ version: "2026.10.1", buildId: "fixture-build", commit: "fixture-commit" }),
    );
    write(
      root,
      "dist/update.mjs",
      header("simple", "src/cli/update-cli/update-command-service-command.ts") +
        'export async function restart() { return (await import("./inspect-abcdefgh.mjs")).findSystemGatewayServices(); }\n',
    );
    write(
      root,
      "dist/inspect-abcdefgh.mjs",
      prefix + "export function findSystemGatewayServices() {}\n",
    );
    expect(() => recordUpdateCompatibilityRelease({ packageDir: root, integrity })).toThrow(
      /Cannot trace inspect-abcdefgh\.mjs export findSystemGatewayServices to its release source/,
    );
  });

  it("ignores an unowned owner-name string plus external star beside a valid current candidate", async () => {
    const inventory = recorded("simple");
    const root = candidate("simple");
    write(
      root,
      "dist/unowned.mjs",
      'const note = "src/daemon/inspect.ts";\nexport * from "opaque-external";\n',
    );
    expect(
      writeUpdateCompatibilityChunks({
        distDir: path.join(root, "dist"),
        sourceDir: root,
        inventory,
      }),
    ).toEqual(["inspect-abcdefgh.mjs"]);
    const bridge = await import(pathToFileURL(path.join(root, "dist/inspect-abcdefgh.mjs")).href);
    expect(bridge.findSystemGatewayServices()).toBe("current");
  });

  it("ignores a recorded importer whose only header is inside a template, despite an external star", () => {
    const root = createTempDir("compat-owner-unowned-recorder-");
    write(root, "package.json", JSON.stringify({ name: "openclaw", version: "2026.10.1" }));
    write(
      root,
      "dist/build-info.json",
      JSON.stringify({ version: "2026.10.1", buildId: "fixture-build", commit: "fixture-commit" }),
    );
    write(
      root,
      "dist/update.mjs",
      "const fake = `\n// src/cli/update-cli/update-command-service-command.ts\n`;\n" +
        'export * from "opaque-external";\n' +
        'export async function restart() { return (await import("./inspect-abcdefgh.mjs")).findSystemGatewayServices(); }\n',
    );
    write(
      root,
      "dist/inspect-abcdefgh.mjs",
      header("simple", owner) + "export function findSystemGatewayServices() {}\n",
    );
    expect(recordUpdateCompatibilityRelease({ packageDir: root, integrity }).chunks).toEqual([]);
  });

  it("caches one real native parse independently of repeated strict inspection failures", () => {
    const root = createTempDir("compat-owner-syntax-cache-");
    const file = write(
      root,
      "unowned.mjs",
      'const note = "src/daemon/inspect.ts";\nexport * from "opaque-external";\n',
    );
    const parse = vi.spyOn(parser, "parseSourceFile");
    try {
      const graph = new ModuleGraph(parser);
      const syntax = graph.syntax(file);
      expect(syntax.ownerSections).toEqual([]);
      expect(graph.syntax(file)).toBe(syntax);
      expect(() => graph.info(file)).toThrow(
        /Cannot enumerate external wildcard exports from opaque-external/,
      );
      expect(() => graph.info(file)).toThrow(
        /Cannot enumerate external wildcard exports from opaque-external/,
      );
      expect(graph.syntax(file).sourceFile).toBe(syntax.sourceFile);
      expect(parse.mock.calls.filter(([name]) => name === file)).toHaveLength(1);
    } finally {
      parse.mockRestore();
    }
  });

  it("reuses the real cached SourceFile and sections when an admitted file is inspected", () => {
    const root = candidate("simple");
    const file = path.join(root, "dist/current.mjs");
    const parse = vi.spyOn(parser, "parseSourceFile");
    try {
      const graph = new ModuleGraph(parser);
      const syntax = graph.syntax(file, fs.readFileSync(file, "utf8"));
      const info = graph.info(file);
      expect(info.sourceFile).toBe(syntax.sourceFile);
      expect(info.ownerSections).toBe(syntax.ownerSections);
      expect(graph.origin(file, "r")).toEqual({ module: owner, symbol });
      expect(parse.mock.calls.filter(([name]) => name === file)).toHaveLength(1);
    } finally {
      parse.mockRestore();
    }
  });

  it("retains strict external-star refusal for an actually admitted current candidate", () => {
    const inventory = recorded("simple");
    const root = candidate(
      "simple",
      header("simple", owner) + 'export * from "opaque-external";\n',
    );
    expect(() =>
      writeUpdateCompatibilityChunks({
        distDir: path.join(root, "dist"),
        sourceDir: root,
        inventory,
      }),
    ).toThrow(/Cannot enumerate external wildcard exports from opaque-external/);
    expect(fs.existsSync(path.join(root, "dist/inspect-abcdefgh.mjs"))).toBe(false);
  });

  it("retains strict external-star refusal for a consumed recorded target", () => {
    const root = createTempDir("compat-owner-consumed-star-");
    write(root, "package.json", JSON.stringify({ name: "openclaw", version: "2026.10.1" }));
    write(
      root,
      "dist/build-info.json",
      JSON.stringify({ version: "2026.10.1", buildId: "fixture-build", commit: "fixture-commit" }),
    );
    write(
      root,
      "dist/update.mjs",
      header("simple", "src/cli/update-cli/update-command-service-command.ts") +
        'export async function restart() { return (await import("./inspect-abcdefgh.mjs")).findSystemGatewayServices(); }\n',
    );
    write(root, "dist/inspect-abcdefgh.mjs", 'export * from "opaque-external";\n');
    expect(() => recordUpdateCompatibilityRelease({ packageDir: root, integrity })).toThrow(
      /Cannot enumerate external wildcard exports from opaque-external/,
    );
  });

  it("retains strict external-star refusal on a transitive binding request through an unowned file", () => {
    const inventory = recorded("simple");
    const root = candidate(
      "simple",
      header("simple", owner) +
        'export { findSystemGatewayServices as r } from "./transitive.mjs";\n',
    );
    write(root, "dist/transitive.mjs", 'export * from "opaque-external";\n');
    expect(() =>
      writeUpdateCompatibilityChunks({
        distDir: path.join(root, "dist"),
        sourceDir: root,
        inventory,
      }),
    ).toThrow(/Cannot enumerate external wildcard exports from opaque-external/);
    expect(fs.existsSync(path.join(root, "dist/inspect-abcdefgh.mjs"))).toBe(false);
  });

  it.each(["// Copyright @license MIT", "// src/@license/inspect.ts"])(
    "does not inherit a prior candidate owner across ambiguous simple marker %j",
    (ambiguous) => {
      const inventory = recorded("simple");
      const root = candidate(
        "simple",
        header("simple", owner) +
          "const before = 1;\n" +
          `${ambiguous}\n` +
          'function findSystemGatewayServices() { return "unowned"; }\nexport { findSystemGatewayServices as r };\n',
      );
      const graph = new ModuleGraph(parser);
      expect(graph.origin(path.join(root, "dist/current.mjs"), "r")).toBeUndefined();
      expect(() =>
        writeUpdateCompatibilityChunks({
          distDir: path.join(root, "dist"),
          sourceDir: root,
          inventory,
        }),
      ).toThrow(/no equivalent current export/);
      expect(fs.existsSync(path.join(root, "dist/inspect-abcdefgh.mjs"))).toBe(false);
    },
  );

  it.each(["// Retained prose @preserve this notice", "// root@vite-ignore.mjs"])(
    "recovers exact candidate provenance at a new unambiguous marker after %j",
    async (ambiguous) => {
      const inventory = recorded("simple");
      const root = candidate(
        "simple",
        header("simple", owner) +
          "const before = 1;\n" +
          `${ambiguous}\nconst unowned = 2;\n` +
          header("simple", owner) +
          'function findSystemGatewayServices() { return "recovered"; }\nexport { findSystemGatewayServices as r };\n',
      );
      expect(
        writeUpdateCompatibilityChunks({
          distDir: path.join(root, "dist"),
          sourceDir: root,
          inventory,
        }),
      ).toEqual(["inspect-abcdefgh.mjs"]);
      const bridge = await import(pathToFileURL(path.join(root, "dist/inspect-abcdefgh.mjs")).href);
      expect(bridge.findSystemGatewayServices()).toBe("recovered");
    },
  );

  it.each(["src/@license/inspect.ts", "src/@preserve/inspect.ts", "root@vite-ignore.mts"])(
    "keeps valid source-mode identity %j literal despite emitted-looking ambiguous comments",
    (module) => {
      const root = createTempDir("compat-owner-literal-source-");
      const file = write(root, module, "// Copyright @license MIT\nexport const original = 1;\n");
      const graph = new ModuleGraph(parser, root);
      expect(graph.syntax(file).ownerSections).toEqual([]);
      expect(graph.origin(file, "original")).toEqual({ module, symbol: "original" });
    },
  );

  it("explicit sourceModule precedence ignores emitted-looking comments in actual source files", () => {
    const root = createTempDir("compat-owner-source-precedence-");
    const file = write(
      root,
      owner,
      "// src/forged.ts\n//#region src/also-forged.ts\nexport function findSystemGatewayServices() {}\n",
    );
    const graph = new ModuleGraph(parser, root);
    expect(graph.localOrigin(file, symbol)).toEqual({ module: owner, symbol });
    expect(graph.info(file).ownerSections).toEqual([]);
  });

  it.each([
    [
      "no marker",
      "function findSystemGatewayServices() {}\nexport { findSystemGatewayServices as r };\n",
    ],
    [
      "wrong owner",
      "// src/daemon/different.ts\nfunction findSystemGatewayServices() {}\nexport { findSystemGatewayServices as r };\n",
    ],
    [
      "wrong symbol",
      "// src/daemon/inspect.ts\nfunction different() {}\nexport { different as r };\n",
    ],
    [
      "template false header",
      "const fake = `\n// src/daemon/inspect.ts\n`;\nfunction findSystemGatewayServices() {}\nexport { findSystemGatewayServices as r };\n",
    ],
    [
      "block false header",
      "/*\n//#region src/daemon/inspect.ts\n// src/daemon/inspect.ts\n*/\nfunction findSystemGatewayServices() {}\nexport { findSystemGatewayServices as r };\n",
    ],
    [
      "nested false header",
      "function nested() {\n// src/daemon/inspect.ts\nreturn 1;\n}\nfunction findSystemGatewayServices() {}\nexport { findSystemGatewayServices as r };\n",
    ],
    [
      "virtual boundary",
      "// src/daemon/inspect.ts\nconst before = 1;\n// virtual:generated\nfunction findSystemGatewayServices() {}\nexport { findSystemGatewayServices as r };\n",
    ],
    [
      "traversal boundary",
      "//#region src/daemon/inspect.ts\nconst before = 1;\n//#region ../src/daemon/inspect.ts\nfunction findSystemGatewayServices() {}\nexport { findSystemGatewayServices as r };\n",
    ],
    [
      "legacy end boundary",
      "//#region src/daemon/inspect.ts\nconst before = 1;\n//#endregion\nfunction findSystemGatewayServices() {}\nexport { findSystemGatewayServices as r };\n",
    ],
  ])("retains strict refusal for %s without creating a compatibility file", (_label, source) => {
    const inventory = recorded("legacy");
    const root = candidate("simple", source);
    expect(() =>
      writeUpdateCompatibilityChunks({
        distDir: path.join(root, "dist"),
        sourceDir: root,
        inventory,
      }),
    ).toThrow(
      /Cannot bridge inspect-abcdefgh\.mjs export findSystemGatewayServices .*no equivalent current export/,
    );
    expect(fs.existsSync(path.join(root, "dist/inspect-abcdefgh.mjs"))).toBe(false);
  });

  it("retains ambiguous-origin refusal for distinct declaration bindings", () => {
    const inventory = recorded("simple");
    const root = candidate("simple");
    write(
      root,
      "dist/duplicate.mjs",
      header("simple", owner) +
        "function findSystemGatewayServices() {}\nexport { findSystemGatewayServices as otherAlias };\n",
    );
    expect(() =>
      writeUpdateCompatibilityChunks({
        distDir: path.join(root, "dist"),
        sourceDir: root,
        inventory,
      }),
    ).toThrow(/ambiguous/);
    expect(fs.existsSync(path.join(root, "dist/inspect-abcdefgh.mjs"))).toBe(false);
  });

  it("resolves all requested mappings before writing any compatibility output", () => {
    const inventory = recorded("simple");
    const first = inventory.releases[0]!.chunks[0]!;
    inventory.releases[0]!.chunks.push({
      ...first,
      path: "second-abcdefgh.mjs",
      imports: [{ ...first.imports[0]!, exports: ["missingGatewayService"] }],
      exports: [
        {
          exported: "missingGatewayService",
          origin: { module: owner, symbol: "missingGatewayService" },
        },
      ],
    });
    const root = candidate("simple");
    expect(() =>
      writeUpdateCompatibilityChunks({
        distDir: path.join(root, "dist"),
        sourceDir: root,
        inventory,
      }),
    ).toThrow(/Cannot bridge second-abcdefgh\.mjs export missingGatewayService/);
    expect(fs.existsSync(path.join(root, "dist/inspect-abcdefgh.mjs"))).toBe(false);
    expect(fs.existsSync(path.join(root, "dist/second-abcdefgh.mjs"))).toBe(false);
  });

  it("never replaces a public entrypoint to conceal a missing export", () => {
    const inventory = recorded("simple");
    inventory.releases[0]!.chunks[0]!.path = "public.mjs";
    const root = candidate("simple");
    const original = "export const different = 1;\n";
    write(root, "dist/public.mjs", original);
    expect(() =>
      writeUpdateCompatibilityChunks({
        distDir: path.join(root, "dist"),
        sourceDir: root,
        inventory,
      }),
    ).toThrow(/Existing update compatibility target public\.mjs lacks findSystemGatewayServices/);
    expect(fs.readFileSync(path.join(root, "dist/public.mjs"), "utf8")).toBe(original);
  });
});
