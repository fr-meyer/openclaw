import fs from "node:fs";
import path from "node:path";
import * as ts from "typescript/unstable/ast";
import { createNativeTypeScriptParser } from "./native-typescript.mts";
import { parseReleaseVersion } from "./release-version.mjs";
import {
  isUpdateCompatibilityChunk,
  UPDATE_COMPATIBILITY_CHUNK_HEADER,
} from "./update-compat-contract.mjs";
import { ModuleGraph, type UpdateCompatibilityOrigin } from "./update-compat-module-graph.mts";
import { emittedOwnerAt, type EmittedOwnerSection } from "./update-compat-owner-sections.mts";
import { isUpdatePackageAssetImport } from "./update-compat-source-imports.mts";

export { isUpdateCompatibilityChunk } from "./update-compat-contract.mjs";
export const UPDATE_COMPATIBILITY_INVENTORY_FILE = "update-compat-inventory.json";
const HASHED_CHUNK = /-[A-Za-z0-9_-]{8}\.m?js$/;
const POST_SWAP_OWNER = /^src\/(?:cli\/update-cli\/|daemon\/|cli\/runtime-cleanup\.ts$)/;
// A nonauthoritative sieve only; native leading-comment sections must still qualify every owner.
const POST_SWAP_OWNER_TEXT =
  /^(?:\ufeff)?\/\/(?:#region | )src\/(?:cli\/update-cli\/|daemon\/|cli\/runtime-cleanup\.ts(?:\r?$))/m;

// These verified releases coalesced lifecycle declarations under the cache module's region.
// Keep this provenance correction only while those releases remain in the supported upgrade window.
const COALESCED_REGISTRY_RELEASES = [
  {
    version: "2026.9.1",
    buildId: "2026.9.1-release-ad6fe23aecb9-2026-09-03T15-04-19.382Z",
    commit: "ad6fe23aecb9b833d68139b0ddc9f239b894d2f1",
    integrity:
      "sha512-0Ve0631CdgkJDwd4NNG1BawIdF5yCL2sO+Tts8amStw+H6vKURTj0K4rOa4+hFpJk1Dnw5LyKl5twzwX1VtA2w==",
    chunk: "registry-lifecycle-CzoxN0g_.js",
  },
  {
    version: "2026.9.2",
    buildId: "2026.9.2-release-3928bad9badf-2026-09-05T15-22-41.651Z",
    commit: "3928bad9badfcb6c7d140530435e806fb8092190",
    integrity:
      "sha512-M6C7UsnX815nv26qBJFYGe6aGzv+ftZLRzV6S9oRXUtXg2Yn67eVntpssT94kgkquKVSeUxerUg0j1ONp4WYQg==",
    chunk: "registry-lifecycle-D1ErazNK.js",
  },
  {
    version: "2026.9.3",
    buildId: "2026.9.3-release-1391f7cd2d40-2026-09-08T07-46-00.264Z",
    commit: "1391f7cd2d40ab5bbcf2f5f831d3a64f520e72d7",
    integrity:
      "sha512-CzDHMeHdnjlIZ76ZyBb1lvLO4H/yBIMYXupFGGBN87x0853y3hg5nLAnKfxSKqLzqhbUKqy9ebDRAWWV4t8aew==",
    chunk: "registry-lifecycle-BxSg6w0a.mjs",
  },
  {
    version: "2026.9.4",
    buildId: "2026.9.4-release-3a9d69db306c-2026-09-10T22-53-16.719Z",
    commit: "3a9d69db306cd7f081e06254cb89c4bcc14a7107",
    integrity:
      "sha512-lTQpEEe1Xm3u2PCHaPEr+vP8paGk1vLdHuzdItsNToaLI6hAqRVvgJYg+GxukJhETJp4tPy/S1Gftl4KuB8n7A==",
    chunk: "registry-lifecycle-Dbi3yP7o.mjs",
  },
];

type UpdateCompatibilityChunk = {
  path: string;
  imports: Array<{ importer: string; owner: string; exports: string[] }>;
  exports: Array<{ exported: string; origin: UpdateCompatibilityOrigin }>;
};
export type UpdateCompatibilityRelease = {
  version: string;
  buildId: string;
  commit: string;
  integrity: string;
  chunks: UpdateCompatibilityChunk[];
};
export type UpdateCompatibilityInventory = {
  schemaVersion: 1;
  releases: UpdateCompatibilityRelease[];
};

function portable(value: string): string {
  return value.split(path.sep).join("/");
}

function moduleFiles(
  root: string,
  enumeration?: CompatibilityPreAdmission["enumeration"],
): string[] {
  const files: string[] = [];
  const visit = (directory: string) => {
    if (enumeration) {
      enumeration.directoriesVisited++;
    }
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      recordCompatibilityEnumeration(enumeration, root, directory, entry);
      const file = path.join(directory, entry.name);
      if (entry.isDirectory()) {
        // Plugin outputs and installed dependencies are independent runtime graphs.
        if (!["node_modules", "extensions", "plugin-sdk"].includes(entry.name)) {
          visit(file);
        }
      } else if (entry.isFile() && /\.m?js$/.test(entry.name)) {
        files.push(file);
      }
    }
  };
  visit(root);
  return files.toSorted();
}

function consumedExports(node: ts.CallExpression): string[] | undefined {
  let expression: ts.Node = node;
  let awaited = false;
  while (
    ts.isAwaitExpression(expression.parent) ||
    ts.isParenthesizedExpression(expression.parent)
  ) {
    awaited ||= ts.isAwaitExpression(expression.parent);
    expression = expression.parent;
  }
  // A direct import() is a Promise; its properties are not namespace exports.
  if (!awaited) {
    return undefined;
  }
  const parent = expression.parent;
  if (ts.isPropertyAccessExpression(parent) && parent.expression === expression) {
    return [parent.name.text];
  }
  if (
    ts.isElementAccessExpression(parent) &&
    parent.expression === expression &&
    ts.isStringLiteralLikeNode(parent.argumentExpression)
  ) {
    return [parent.argumentExpression.text];
  }
  if (
    ts.isVariableDeclaration(parent) &&
    parent.initializer === expression &&
    ts.isObjectBindingPattern(parent.name)
  ) {
    const names: string[] = [];
    for (const element of parent.name.elements) {
      const name = element.propertyName ?? element.name;
      if (element.dotDotDotToken || !name || !ts.isIdentifier(name)) {
        return undefined;
      }
      names.push(name.text);
    }
    return names;
  }
  return undefined;
}

/** Record the package's emitted imports, without executing any package code. */
export function recordUpdateCompatibilityRelease(params: {
  packageDir: string;
  integrity: string;
}): UpdateCompatibilityRelease {
  const packageDir = path.resolve(params.packageDir);
  const distDir = path.join(packageDir, "dist");
  const packageJson = JSON.parse(fs.readFileSync(path.join(packageDir, "package.json"), "utf8"));
  const build = JSON.parse(fs.readFileSync(path.join(distDir, "build-info.json"), "utf8"));
  if (
    packageJson.name !== "openclaw" ||
    packageJson.version !== build.version ||
    typeof build.buildId !== "string" ||
    typeof build.commit !== "string" ||
    !/^sha512-[A-Za-z0-9+/]+=*$/.test(params.integrity)
  ) {
    throw new Error(
      "Update compatibility inventory requires an OpenClaw release build and npm SHA-512 integrity",
    );
  }
  const historicalRegistryChunk = COALESCED_REGISTRY_RELEASES.find(
    (release) =>
      release.version === packageJson.version &&
      release.buildId === build.buildId &&
      release.commit === build.commit &&
      release.integrity === params.integrity,
  )?.chunk;
  using parser = createNativeTypeScriptParser({ cwd: packageDir });
  const graph = new ModuleGraph(parser);
  const chunks = new Map<string, UpdateCompatibilityChunk>();
  for (const file of moduleFiles(distDir)) {
    const source = fs.readFileSync(file, "utf8");
    // Text is only a cheap sieve. Cached native AST sections alone establish ownership.
    if (!source.includes("import(") || !POST_SWAP_OWNER_TEXT.test(source)) {
      continue;
    }
    const syntax = graph.syntax(file, source);
    if (
      !syntax.ownerSections.some(
        (section) => section.module !== undefined && POST_SWAP_OWNER.test(section.module),
      )
    ) {
      continue;
    }
    const visit = (node: ts.Node) => {
      if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
        const owner = emittedOwnerAt(syntax.ownerSections, node.getStart(syntax.sourceFile));
        // The wizard's only lazy command import starts the update, before replacement.
        if (owner && POST_SWAP_OWNER.test(owner) && owner !== "src/cli/update-cli/wizard.ts") {
          const specifier = node.arguments[0];
          if (!specifier || !ts.isStringLiteralLikeNode(specifier)) {
            if (isUpdatePackageAssetImport(owner, node)) {
              return;
            }
            throw new Error(`Nonliteral post-swap import in ${file}: ${node.getText()}`);
          }
          if (specifier.text.startsWith(".")) {
            const target = path.resolve(path.dirname(file), specifier.text);
            const relative = portable(path.relative(distDir, target));
            if (relative.startsWith("../")) {
              throw new Error(`Post-swap import escapes dist: ${relative}`);
            }
            const names = consumedExports(node) ?? graph.names(target);
            const chunk = chunks.get(relative) ?? { path: relative, imports: [], exports: [] };
            chunk.imports.push({
              importer: portable(path.relative(distDir, file)),
              owner,
              exports: names.toSorted(),
            });
            for (const exported of names) {
              if (chunk.exports.some((entry) => entry.exported === exported)) {
                continue;
              }
              let origin = graph.origin(target, exported);
              if (!origin) {
                throw new Error(
                  `Cannot trace ${relative} export ${exported} to its release source`,
                );
              }
              if (
                relative === historicalRegistryChunk &&
                exported === "markPluginRegistryRetired" &&
                origin.module === "src/plugins/loader-cache-state.ts" &&
                origin.symbol === "markPluginRegistryRetired"
              ) {
                origin = { module: "src/plugins/registry-lifecycle.ts", symbol: origin.symbol };
              }
              chunk.exports.push({ exported, origin });
            }
            chunks.set(relative, chunk);
          }
        }
      }
      node.forEachChild(visit);
    };
    visit(syntax.sourceFile);
  }
  return {
    version: packageJson.version,
    buildId: build.buildId,
    commit: build.commit,
    integrity: params.integrity,
    chunks: [...chunks.values()]
      .toSorted((a, b) => a.path.localeCompare(b.path))
      .map((chunk) => ({
        path: chunk.path,
        imports: chunk.imports,
        exports: chunk.exports.toSorted((a, b) => a.exported.localeCompare(b.exported)),
      })),
  };
}

function object(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function safeRelative(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    !value.includes("\\") &&
    !path.posix.isAbsolute(value) &&
    !value.split("/").includes("..")
  );
}
function identifier(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z_$][\w$]*$/.test(value);
}

export function readUpdateCompatibilityInventory(file: string): UpdateCompatibilityInventory {
  const value: unknown = JSON.parse(fs.readFileSync(file, "utf8"));
  return parseUpdateCompatibilityInventory(value, file);
}

export function parseUpdateCompatibilityInventory(
  value: unknown,
  file = "update compatibility inventory",
): UpdateCompatibilityInventory {
  if (
    !object(value) ||
    value.schemaVersion !== 1 ||
    !Array.isArray(value.releases) ||
    value.releases.length < 1
  ) {
    throw new Error(`Invalid update compatibility inventory: ${file}`);
  }
  const releases: UpdateCompatibilityRelease[] = value.releases.map((release) => {
    if (
      !object(release) ||
      typeof release.version !== "string" ||
      typeof release.buildId !== "string" ||
      typeof release.commit !== "string" ||
      typeof release.integrity !== "string" ||
      !Array.isArray(release.chunks)
    ) {
      throw new Error(`Invalid release in ${file}`);
    }
    const chunks: UpdateCompatibilityChunk[] = release.chunks.map((chunk) => {
      if (
        !object(chunk) ||
        !safeRelative(chunk.path) ||
        !/\.m?js$/.test(chunk.path) ||
        !Array.isArray(chunk.imports) ||
        !Array.isArray(chunk.exports) ||
        chunk.imports.length === 0 ||
        chunk.exports.length === 0
      ) {
        throw new Error(`Invalid chunk in ${file}`);
      }
      const imports = chunk.imports.map((entry) => {
        if (
          !object(entry) ||
          !safeRelative(entry.importer) ||
          !safeRelative(entry.owner) ||
          !Array.isArray(entry.exports) ||
          !entry.exports.every(identifier)
        ) {
          throw new Error(`Invalid import in ${file}`);
        }
        return { importer: entry.importer, owner: entry.owner, exports: entry.exports };
      });
      const exports = chunk.exports.map((entry) => {
        if (
          !object(entry) ||
          !identifier(entry.exported) ||
          !object(entry.origin) ||
          !safeRelative(entry.origin.module) ||
          !identifier(entry.origin.symbol)
        ) {
          throw new Error(`Invalid export in ${file}`);
        }
        return {
          exported: entry.exported,
          origin: { module: entry.origin.module, symbol: entry.origin.symbol },
        };
      });
      for (const entry of imports) {
        for (const name of entry.exports) {
          if (!exports.some((exported) => exported.exported === name)) {
            throw new Error(`Missing recorded export ${chunk.path}:${name} in ${file}`);
          }
        }
      }
      return { path: chunk.path, imports, exports };
    });
    return {
      version: release.version,
      buildId: release.buildId,
      commit: release.commit,
      integrity: release.integrity,
      chunks,
    };
  });
  const versions = new Set<string>();
  for (const release of releases) {
    if (
      parseReleaseVersion(release.version)?.version !== release.version ||
      versions.has(release.version)
    ) {
      throw new Error(`Invalid or duplicate release version ${release.version} in ${file}`);
    }
    versions.add(release.version);
  }
  collectRequiredCompatibilityChunks(releases);
  return { schemaVersion: 1, releases };
}

function collectRequiredCompatibilityChunks(
  releases: UpdateCompatibilityRelease[],
): UpdateCompatibilityChunk[] {
  const requiredByPath = new Map<string, UpdateCompatibilityChunk>();
  const exportVersions = new Map<string, string>();
  for (const release of releases) {
    for (const chunk of release.chunks) {
      const merged = requiredByPath.get(chunk.path) ?? {
        path: chunk.path,
        imports: [],
        exports: [],
      };
      for (const entry of chunk.exports) {
        const previous = merged.exports.find((candidate) => candidate.exported === entry.exported);
        const key = `${chunk.path}:${entry.exported}`;
        if (
          previous &&
          (previous.origin.module !== entry.origin.module ||
            previous.origin.symbol !== entry.origin.symbol)
        ) {
          throw new Error(
            `Release inventories disagree about ${key}: ${exportVersions.get(key)} uses ${previous.origin.module}:${previous.origin.symbol}; ${release.version} uses ${entry.origin.module}:${entry.origin.symbol}`,
          );
        }
        if (!previous) {
          merged.exports.push(entry);
          exportVersions.set(key, release.version);
        }
      }
      requiredByPath.set(chunk.path, merged);
    }
  }
  return [...requiredByPath.values()];
}

export function listUpdateCompatibilityChunkPaths(
  inventory: UpdateCompatibilityInventory,
): string[] {
  return [
    ...new Set(
      inventory.releases.flatMap((release) =>
        release.chunks.filter((chunk) => HASHED_CHUNK.test(chunk.path)).map((chunk) => chunk.path),
      ),
    ),
  ].toSorted();
}

/** Follow the old owner's current lexical binding when its implementation moves. */
function currentOrigin(
  origin: UpdateCompatibilityOrigin,
  sourceDir: string,
  graph: ModuleGraph,
): UpdateCompatibilityOrigin {
  const file = path.join(sourceDir, origin.module);
  if (!fs.existsSync(file)) {
    return origin;
  }
  const resolved = graph.localOrigin(file, origin.symbol) ?? graph.origin(file, origin.symbol);
  if (resolved) {
    return resolved;
  }
  const info = graph.info(file);
  if (info.imports.has(origin.symbol) || info.exports.has(origin.symbol)) {
    throw new Error(`Cannot resolve current source binding ${origin.module}:${origin.symbol}`);
  }
  return origin;
}

type CompatibilityDiagnosticRow = {
  rank: number;
  name: string;
  detail: Record<string, string | boolean | undefined>;
};
type CompatibilityDiagnosticCounts = {
  declarations: number;
  imports: number;
  exports: number;
  resolvedBindings: number;
};
type CompatibilityDiagnosticFile = {
  file: string;
  rank: number;
  ownerRegion: boolean;
  rawCounts: { declarations: number; imports: number; exports: number; stars: number };
  exact: CompatibilityDiagnosticCounts;
  requestedExport: Record<string, string | boolean | undefined>;
  eligibleRows: number;
  fieldsMayBeTruncated: boolean;
  rows: CompatibilityDiagnosticRow[];
};
type CompatibilityDiagnosticTarget = {
  origin: UpdateCompatibilityOrigin;
  inspectedFiles: number;
  candidateFilesExamined: number;
  collectionFailures: number;
  exact: CompatibilityDiagnosticCounts;
  eligibleRows: number;
  rawCounts: { declarations: number; imports: number; exports: number; stars: number };
  resolutions: { found: number; ambiguous: number; unresolved: number; notInspected: number };
  files: CompatibilityDiagnosticFile[];
};
type CompatibilityDiagnosticIndex = Map<string, CompatibilityDiagnosticTarget>;
type CompatibilityDiagnosticRawBinding =
  ReturnType<ModuleGraph["info"]>["exports"] extends Map<string, infer Binding> ? Binding : never;

const diagnosticOriginKey = (origin: UpdateCompatibilityOrigin) =>
  `${origin.module}\0${origin.symbol}`;
const diagnosticText = (value: string) =>
  value.length <= 128 ? value : `${value.slice(0, 125)}...`;
const diagnosticModule = (value: string) =>
  /^(?:[A-Za-z][A-Za-z\d+.-]*:|[\\/]|\.\.[\\/])/.test(value)
    ? "[outside source]"
    : diagnosticText(value);
const diagnosticCompare = (left: string, right: string) =>
  left < right ? -1 : left > right ? 1 : 0;
// Textual prefix is context priority only, never evidence of equivalent bindings.
const diagnosticNameContext = (name: string, requested: string) =>
  name.length > requested.length && name.startsWith(requested);
const diagnosticCounts = (): CompatibilityDiagnosticCounts => ({
  declarations: 0,
  imports: 0,
  exports: 0,
  resolvedBindings: 0,
});

function createCompatibilityDiagnosticIndex(
  origins: Iterable<UpdateCompatibilityOrigin>,
): CompatibilityDiagnosticIndex {
  const index: CompatibilityDiagnosticIndex = new Map();
  try {
    for (const origin of origins) {
      const key = diagnosticOriginKey(origin);
      if (!index.has(key)) {
        index.set(key, {
          origin,
          inspectedFiles: 0,
          candidateFilesExamined: 0,
          collectionFailures: 0,
          exact: diagnosticCounts(),
          eligibleRows: 0,
          rawCounts: { declarations: 0, imports: 0, exports: 0, stars: 0 },
          resolutions: { found: 0, ambiguous: 0, unresolved: 0, notInspected: 0 },
          files: [],
        });
      }
    }
  } catch {
    index.clear();
  }
  return index;
}

/** Retain the most relevant files/rows for every requested origin, not lexical prefixes. */
function recordCompatibilityDiagnosticFile(params: {
  index: CompatibilityDiagnosticIndex;
  distDir: string;
  file: string;
  source: string;
  graph: ModuleGraph;
}): void {
  try {
    for (const target of params.index.values()) {
      target.candidateFilesExamined++;
    }
    const relative = (file: string) => {
      const value = portable(path.relative(params.distDir, file));
      return diagnosticText(
        value === ".." || value.startsWith("../") || path.isAbsolute(value)
          ? "[outside dist]"
          : value,
      );
    };
    const raw = (
      binding: CompatibilityDiagnosticRawBinding,
    ): Record<string, string | undefined> => {
      if ("local" in binding) {
        return { rawKind: "local", rawSymbol: diagnosticText(binding.local) };
      }
      if ("file" in binding) {
        return {
          rawKind: "file",
          rawFile: relative(binding.file),
          rawSymbol: diagnosticText(binding.symbol),
        };
      }
      // External specifiers can be URLs; deliberately do not print their values.
      return {
        rawKind: "namespace" in binding ? "namespace" : "external",
        rawSymbol: "symbol" in binding ? diagnosticText(binding.symbol) : "*",
      };
    };
    const resolved = (binding: NonNullable<ReturnType<ModuleGraph["binding"]>>) => ({
      bindingKind: binding.kind,
      bindingFile: binding.kind === "file" ? relative(binding.file) : undefined,
      bindingSymbol: diagnosticText(binding.symbol),
      originModule: binding.origin ? diagnosticModule(binding.origin.module) : undefined,
      originSymbol: binding.origin ? diagnosticText(binding.origin.symbol) : undefined,
    });
    const info = params.graph.info(params.file);
    const byModule = new Map<string, CompatibilityDiagnosticTarget[]>();
    for (const target of params.index.values()) {
      const targets = byModule.get(target.origin.module) ?? [];
      targets.push(target);
      byModule.set(target.origin.module, targets);
    }
    const owners = new Set<string>();
    for (const section of info.ownerSections) {
      if (section.module !== undefined && byModule.has(section.module)) {
        owners.add(section.module);
      }
    }
    for (const origin of info.declarations.values()) {
      if (origin && byModule.has(origin.module)) {
        owners.add(origin.module);
      }
    }
    const summaries = new Map<CompatibilityDiagnosticTarget, CompatibilityDiagnosticFile>();
    const summary = (target: CompatibilityDiagnosticTarget) => {
      let value = summaries.get(target);
      if (!value) {
        value = {
          file: relative(params.file),
          rank: 1,
          ownerRegion: owners.has(target.origin.module),
          rawCounts: {
            declarations: info.declarations.size,
            imports: info.imports.size,
            exports: info.exports.size,
            stars: info.stars.length,
          },
          exact: diagnosticCounts(),
          requestedExport: { state: "not-inspected" },
          eligibleRows: 0,
          fieldsMayBeTruncated: relative(params.file).endsWith("..."),
          rows: [],
        };
        summaries.set(target, value);
      }
      return value;
    };
    const add = (value: CompatibilityDiagnosticFile, row: CompatibilityDiagnosticRow) => {
      value.eligibleRows++;
      value.rank = Math.max(value.rank, row.rank);
      value.fieldsMayBeTruncated ||= Object.values(row.detail).some(
        (field) => typeof field === "string" && field.endsWith("..."),
      );
      value.rows.push(row);
      value.rows.sort(
        (left, right) => right.rank - left.rank || diagnosticCompare(left.name, right.name),
      );
      if (value.rows.length > 6) {
        value.rows.pop();
      }
    };
    for (const target of params.index.values()) {
      if (owners.has(target.origin.module)) {
        summary(target);
      }
    }
    // names() supplies uniquely resolved bindings ONLY; raw maps below supply negative evidence.
    for (const exported of params.graph.names(params.file)) {
      const binding = params.graph.binding(params.file, exported);
      if (!binding?.origin) {
        continue;
      }
      for (const target of byModule.get(binding.origin.module) ?? []) {
        const value = summary(target);
        const exact = binding.origin.symbol === target.origin.symbol;
        if (exact) {
          value.exact.resolvedBindings++;
        }
        const alias = info.exports.get(exported);
        add(value, {
          rank: exact
            ? 10
            : diagnosticNameContext(binding.origin.symbol, target.origin.symbol)
              ? 7
              : 3,
          name: `resolved:${exported}`,
          detail: {
            kind: "resolved-export",
            exported: diagnosticText(exported),
            ...resolved(binding),
            textualPrefixContext: diagnosticNameContext(
              binding.origin.symbol,
              target.origin.symbol,
            ),
            ...(alias ? raw(alias) : { rawKind: "inherited-or-star" }),
          },
        });
      }
    }
    for (const [target, value] of summaries) {
      const symbol = target.origin.symbol;
      for (const [name, origin] of info.declarations) {
        const exact = name === symbol && origin?.module === target.origin.module;
        if (exact) {
          value.exact.declarations++;
        }
        if (exact || origin?.module === target.origin.module || name === symbol) {
          add(value, {
            rank: exact
              ? 9
              : origin?.module === target.origin.module && diagnosticNameContext(name, symbol)
                ? 7
                : name === symbol
                  ? 6
                  : 3,
            name: `declaration:${name}`,
            detail: {
              kind: "declaration",
              symbol: diagnosticText(name),
              textualPrefixContext: diagnosticNameContext(name, symbol),
              originModule: origin ? diagnosticModule(origin.module) : undefined,
              originSymbol: origin ? diagnosticText(origin.symbol) : undefined,
            },
          });
        }
      }
      for (const [name, binding] of info.imports) {
        const exact = name === symbol || ("symbol" in binding && binding.symbol === symbol);
        const context =
          diagnosticNameContext(name, symbol) ||
          ("symbol" in binding && diagnosticNameContext(binding.symbol, symbol));
        if (exact || context) {
          if (exact) {
            value.exact.imports++;
          }
          add(value, {
            rank: exact ? 6 : 4,
            name: `import:${name}`,
            detail: {
              kind: "import-alias",
              local: diagnosticText(name),
              textualPrefixContext: context,
              ...raw(binding),
            },
          });
        }
      }
      for (const [name, binding] of info.exports) {
        const exact =
          name === symbol ||
          ("local" in binding && binding.local === symbol) ||
          ("symbol" in binding && binding.symbol === symbol);
        if (exact) {
          value.exact.exports++;
        }
        const origin = "local" in binding ? info.declarations.get(binding.local) : undefined;
        const context =
          diagnosticNameContext(name, symbol) ||
          ("local" in binding && diagnosticNameContext(binding.local, symbol)) ||
          ("symbol" in binding && diagnosticNameContext(binding.symbol, symbol));
        add(value, {
          rank:
            exact && origin?.module === target.origin.module
              ? 8
              : context && origin?.module === target.origin.module
                ? 7
                : exact
                  ? 6
                  : context
                    ? 4
                    : origin?.module === target.origin.module
                      ? 3
                      : 1,
          name: `export:${name}`,
          detail: {
            kind: "raw-export-alias",
            exported: diagnosticText(name),
            textualPrefixContext: context,
            ...raw(binding),
            originModule: origin ? diagnosticModule(origin.module) : undefined,
            originSymbol: origin ? diagnosticText(origin.symbol) : undefined,
          },
        });
      }
      for (const star of info.stars) {
        add(value, {
          rank: 1,
          name: `star:${star}`,
          detail: { kind: "star-reexport", file: relative(star) },
        });
      }
      // Resolve the actual requested name even when names() filtered it out.
      try {
        const binding = params.graph.binding(params.file, symbol);
        value.requestedExport = binding
          ? {
              state: "found",
              ...resolved(binding),
              originMatches:
                binding.origin?.module === target.origin.module && binding.origin.symbol === symbol,
            }
          : { state: "unresolved" };
      } catch (error) {
        value.requestedExport = {
          state:
            error instanceof Error && error.message.startsWith("Ambiguous export ")
              ? "ambiguous"
              : "not-inspected",
        };
      }
      value.rank = Math.max(
        value.rank,
        value.exact.resolvedBindings
          ? 10
          : value.exact.declarations
            ? 9
            : value.exact.imports || value.exact.exports
              ? 6
              : value.requestedExport.state === "ambiguous"
                ? 6
                : 1,
      );
      value.fieldsMayBeTruncated ||= Object.values(value.requestedExport).some(
        (field) => typeof field === "string" && field.endsWith("..."),
      );
      target.inspectedFiles++;
      target.eligibleRows += value.eligibleRows;
      for (const key of ["declarations", "imports", "exports", "stars"] as const) {
        target.rawCounts[key] += value.rawCounts[key];
      }
      for (const key of ["declarations", "imports", "exports", "resolvedBindings"] as const) {
        target.exact[key] += value.exact[key];
      }
      const state = value.requestedExport.state;
      if (state === "found" || state === "ambiguous" || state === "unresolved") {
        target.resolutions[state]++;
      } else {
        target.resolutions.notInspected++;
      }
      target.files.push(value);
      target.files.sort(
        (left, right) => right.rank - left.rank || diagnosticCompare(left.file, right.file),
      );
      if (target.files.length > 3) {
        target.files.pop();
      }
    }
  } catch {
    // Never replace successful matching or its primary fail-closed exception with collection errors.
    for (const target of params.index.values()) {
      target.collectionFailures++;
    }
  }
}

// Observational only: these counters/samples never supply bridge candidates or origins.
type CompatibilityPreAdmission = {
  enumeration: {
    directoriesVisited: number;
    entries: number;
    directories: number;
    files: number;
    otherEntries: number;
    js: number;
    mjs: number;
    nestedModules: number;
    prunedDirectories: number;
    directorySamples: string[];
    prunedDirectorySamples: string[];
    failures: number;
  };
  requiredOwners: number;
  dispositions: {
    independentGraph: number;
    compatibilityShim: number;
    noOwnerMarker: number;
    admitted: number;
  };
  independentSourcesNotRead: number;
  strictMarkerLines: number;
  requiredOwnerMarkerLines: number;
  markerLikeLines: number;
  markerSamples: Array<{ file: string; line: string }>;
  collectionFailures: number;
  targets: Map<
    string,
    {
      origin: UpdateCompatibilityOrigin;
      moduleMentionFiles: number;
      symbolMentionFiles: number;
      strictOwnerFiles: number;
      relevantFiles: number;
      samples: Array<{
        file: string;
        rank: number;
        disposition: string;
        moduleMention: boolean;
        symbolMention: boolean;
        strictOwner: boolean;
        moduleLine?: string;
        symbolLine?: string;
      }>;
    }
  >;
};

function createCompatibilityPreAdmission(
  index: CompatibilityDiagnosticIndex,
  requiredOwners: number,
): CompatibilityPreAdmission {
  return {
    enumeration: {
      directoriesVisited: 0,
      entries: 0,
      directories: 0,
      files: 0,
      otherEntries: 0,
      js: 0,
      mjs: 0,
      nestedModules: 0,
      prunedDirectories: 0,
      directorySamples: [],
      prunedDirectorySamples: [],
      failures: 0,
    },
    requiredOwners,
    dispositions: { independentGraph: 0, compatibilityShim: 0, noOwnerMarker: 0, admitted: 0 },
    independentSourcesNotRead: 0,
    strictMarkerLines: 0,
    requiredOwnerMarkerLines: 0,
    markerLikeLines: 0,
    markerSamples: [],
    collectionFailures: 0,
    targets: new Map(
      [...index].map(([key, { origin }]) => [
        key,
        {
          origin,
          moduleMentionFiles: 0,
          symbolMentionFiles: 0,
          strictOwnerFiles: 0,
          relevantFiles: 0,
          samples: [],
        },
      ]),
    ),
  };
}

function recordCompatibilityEnumeration(
  counts: CompatibilityPreAdmission["enumeration"] | undefined,
  root: string,
  directory: string,
  entry: fs.Dirent,
): void {
  if (!counts) {
    return;
  }
  try {
    counts.entries++;
    const relative = portable(path.relative(root, path.join(directory, entry.name)));
    const retain = (values: string[]) => {
      values.push(diagnosticText(relative));
      values.sort(diagnosticCompare);
      if (values.length > 3) {
        values.pop();
      }
    };
    if (entry.isDirectory()) {
      counts.directories++;
      retain(counts.directorySamples);
      if (["node_modules", "extensions", "plugin-sdk"].includes(entry.name)) {
        counts.prunedDirectories++;
        retain(counts.prunedDirectorySamples);
      }
    } else if (entry.isFile()) {
      counts.files++;
      if (entry.name.endsWith(".mjs")) {
        counts.mjs++;
      } else if (entry.name.endsWith(".js")) {
        counts.js++;
      }
      if (/\.m?js$/.test(entry.name) && directory !== root) {
        counts.nestedModules++;
      }
    } else {
      counts.otherEntries++;
    }
  } catch {
    counts.failures++;
  }
}

/** Observe already-read source and already-qualified sections; text never establishes admission. */
function recordCompatibilityPreAdmission(
  state: CompatibilityPreAdmission,
  relative: string,
  source: string | undefined,
  ownerModules: Set<string>,
  compatibilityShim?: boolean,
  ownerSections: readonly EmittedOwnerSection[] = [],
): void {
  try {
    if (source === undefined) {
      state.dispositions.independentGraph++;
      state.independentSourcesNotRead++;
      return;
    }
    const owners = ownerSections.flatMap((section) =>
      section.module === undefined ? [] : [section.module],
    );
    const disposition =
      (compatibilityShim ?? isUpdateCompatibilityChunk(source))
        ? "compatibilityShim"
        : owners.some((owner) => ownerModules.has(owner))
          ? "admitted"
          : "noOwnerMarker";
    state.dispositions[disposition]++;
    state.strictMarkerLines += owners.length;
    state.requiredOwnerMarkerLines += owners.filter((owner) => ownerModules.has(owner)).length;
    // Preserve literal spacing/CR via JSON escaping. This is text, not parsed provenance.
    for (const match of source.matchAll(/^[^\n]*(?:#\s*region|\/\/ src\/)[^\n]*$/gm)) {
      state.markerLikeLines++;
      state.markerSamples.push({ file: diagnosticText(relative), line: diagnosticText(match[0]) });
      state.markerSamples.sort(
        (left, right) =>
          diagnosticCompare(left.file, right.file) || diagnosticCompare(left.line, right.line),
      );
      if (state.markerSamples.length > 3) {
        state.markerSamples.pop();
      }
    }
    const lineAt = (needle: string) => {
      const offset = source.indexOf(needle);
      if (offset < 0) {
        return undefined;
      }
      const start = Math.max(source.lastIndexOf("\n", offset) + 1, offset - 16);
      // Bound before slicing, including single-line/minified output.
      return diagnosticText(
        source.slice(
          start,
          Math.min(
            !source.includes("\n", offset) ? source.length : source.indexOf("\n", offset),
            start + 129,
          ),
        ),
      );
    };
    for (const target of state.targets.values()) {
      const moduleMention = source.includes(target.origin.module);
      const symbolMention = source.includes(target.origin.symbol);
      const strictOwner = owners.includes(target.origin.module);
      if (moduleMention) {
        target.moduleMentionFiles++;
      }
      if (symbolMention) {
        target.symbolMentionFiles++;
      }
      if (strictOwner) {
        target.strictOwnerFiles++;
      }
      if (!moduleMention && !symbolMention && !strictOwner) {
        continue;
      }
      target.relevantFiles++;
      target.samples.push({
        file: diagnosticText(relative),
        rank: (symbolMention ? 4 : 0) + (moduleMention ? 2 : 0) + (strictOwner ? 1 : 0),
        disposition,
        moduleMention,
        symbolMention,
        strictOwner,
        moduleLine: lineAt(target.origin.module),
        symbolLine: lineAt(target.origin.symbol),
      });
      target.samples.sort(
        (left, right) => right.rank - left.rank || diagnosticCompare(left.file, right.file),
      );
      if (target.samples.length > 3) {
        target.samples.pop();
      }
    }
  } catch {
    state.collectionFailures++;
  }
}

/** Failure-only raw metadata for at most 2 targets * 3 relevant rejected files. */
function compatibilityPreAdmissionDiagnostics(
  state: CompatibilityPreAdmission,
  origins: UpdateCompatibilityOrigin[],
  distDir: string,
  graph: ModuleGraph,
) {
  try {
    const targets = origins
      .filter(
        (origin, index) =>
          origins.findIndex(
            (other) => diagnosticOriginKey(other) === diagnosticOriginKey(origin),
          ) === index,
      )
      .map((origin) => {
        const target = state.targets.get(diagnosticOriginKey(origin));
        return {
          origin: {
            module: diagnosticModule(origin.module),
            symbol: diagnosticText(origin.symbol),
          },
          moduleMentionFiles: target?.moduleMentionFiles ?? 0,
          symbolMentionFiles: target?.symbolMentionFiles ?? 0,
          strictOwnerFiles: target?.strictOwnerFiles ?? 0,
          relevantFiles: target?.relevantFiles ?? 0,
          samples: (target?.samples ?? []).map((sample) => {
            const value = Object.assign({}, sample, {
              rawMetadata: {
                state: "not-inspected",
                matchingRows: 0,
                rawCounts: undefined as
                  | { declarations: number; imports: number; exports: number; stars: number }
                  | undefined,
                rows: [] as Array<Record<string, string>>,
              },
            });
            // Never dereference a truncated path or resolve bindings from rejected graphs.
            if (sample.disposition === "admitted" || sample.file.endsWith("...")) {
              return value;
            }
            try {
              const info = graph.info(path.join(distDir, sample.file));
              const rows: Array<Record<string, string>> = [];
              let matchingRows = 0;
              const add = (row: Record<string, string>) => {
                matchingRows++;
                if (rows.length < 2) {
                  rows.push(row);
                }
              };
              for (const [name, declarationOrigin] of info.declarations) {
                if (
                  name === target!.origin.symbol ||
                  diagnosticNameContext(name, target!.origin.symbol)
                ) {
                  add({
                    kind: "declaration",
                    name: diagnosticText(name),
                    textualPrefixContext: String(
                      diagnosticNameContext(name, target!.origin.symbol),
                    ),
                    originModule: declarationOrigin
                      ? diagnosticModule(declarationOrigin.module)
                      : "[no owner]",
                    originSymbol: declarationOrigin
                      ? diagnosticText(declarationOrigin.symbol)
                      : "[no owner]",
                  });
                }
              }
              for (const [kind, bindings] of [
                ["import", info.imports],
                ["export", info.exports],
              ] as const) {
                for (const [name, binding] of bindings) {
                  const symbol =
                    "local" in binding
                      ? binding.local
                      : "symbol" in binding
                        ? binding.symbol
                        : undefined;
                  const context =
                    diagnosticNameContext(name, target!.origin.symbol) ||
                    (symbol !== undefined && diagnosticNameContext(symbol, target!.origin.symbol));
                  if (
                    name === target!.origin.symbol ||
                    symbol === target!.origin.symbol ||
                    context
                  ) {
                    add({
                      kind,
                      name: diagnosticText(name),
                      rawSymbol: symbol ? diagnosticText(symbol) : "*",
                      textualPrefixContext: String(context),
                      rawKind:
                        "local" in binding
                          ? "local"
                          : "file" in binding
                            ? "file"
                            : "namespace" in binding
                              ? "namespace"
                              : "external",
                      ...("file" in binding
                        ? {
                            rawFile: diagnosticModule(
                              portable(path.relative(distDir, binding.file)),
                            ),
                          }
                        : {}),
                    });
                  }
                }
              }
              value.rawMetadata = {
                state: "inspected-raw-only",
                matchingRows,
                rows,
                rawCounts: {
                  declarations: info.declarations.size,
                  imports: info.imports.size,
                  exports: info.exports.size,
                  stars: info.stars.length,
                },
              };
            } catch {
              value.rawMetadata.state = "collection-failed";
            }
            return value;
          }),
        };
      });
    const value = {
      enumeration: {
        ...state.enumeration,
        directorySamples: [...state.enumeration.directorySamples],
        prunedDirectorySamples: [...state.enumeration.prunedDirectorySamples],
        moduleFiles: state.enumeration.js + state.enumeration.mjs,
      },
      requiredOwners: state.requiredOwners,
      dispositions: { ...state.dispositions },
      sourceFilesObserved:
        state.dispositions.compatibilityShim +
        state.dispositions.noOwnerMarker +
        state.dispositions.admitted,
      independentSourcesNotRead: state.independentSourcesNotRead,
      strictMarkerLines: state.strictMarkerLines,
      requiredOwnerMarkerLines: state.requiredOwnerMarkerLines,
      markerLikeLines: state.markerLikeLines,
      markerSamples: [...state.markerSamples],
      collectionFailures: state.collectionFailures,
      scope:
        "Visited entries only; pruned directories not traversed; owner counts cover AST-qualified preselected files; mentions are text, not binding equivalence",
      limits: {
        filesPerTarget: 3,
        rawRowsPerFile: 2,
        markerSamples: 3,
        directorySamples: 3,
        utf8Bytes: 4096,
      },
      truncated:
        state.markerLikeLines > state.markerSamples.length ||
        state.enumeration.directories > state.enumeration.directorySamples.length ||
        state.enumeration.prunedDirectories > state.enumeration.prunedDirectorySamples.length ||
        targets.some(
          (target) =>
            target.relevantFiles > target.samples.length ||
            target.samples.some(
              (sample) =>
                sample.rawMetadata.matchingRows > sample.rawMetadata.rows.length ||
                [sample.file, sample.moduleLine, sample.symbolLine].some((field) =>
                  field?.endsWith("..."),
                ),
            ),
        ),
      targets,
    };
    // Reserve room for existing origin diagnostics within their unchanged 8 KiB total.
    for (let n = 0; Buffer.byteLength(JSON.stringify(value), "utf8") > 4096 && n < 32; n++) {
      value.truncated = true;
      const targetWithExtraSamples = targets
        .toReversed()
        .find((target) => target.samples.length > 1);
      const extraRow = targets
        .flatMap((target) => target.samples)
        .find((sample) => sample.rawMetadata.rows.length > 1);
      const anyRow = targets
        .flatMap((target) => target.samples)
        .find((sample) => sample.rawMetadata.rows.length);
      if (value.enumeration.directorySamples.length) {
        value.enumeration.directorySamples.pop();
      } else if (value.enumeration.prunedDirectorySamples.length) {
        value.enumeration.prunedDirectorySamples.pop();
      } else if (value.markerSamples.length > 1) {
        value.markerSamples.pop();
      } else if (targetWithExtraSamples) {
        targetWithExtraSamples.samples.pop();
      } else if (extraRow) {
        extraRow.rawMetadata.rows.pop();
      } else if (value.markerSamples.length) {
        value.markerSamples.pop();
      } else if (anyRow) {
        anyRow.rawMetadata.rows.pop();
      } else {
        const remaining = targets.toReversed().find((target) => target.samples.length);
        if (remaining) {
          remaining.samples.pop();
        } else {
          break;
        }
      }
    }
    if (Buffer.byteLength(JSON.stringify(value), "utf8") > 4096) {
      value.truncated = true;
      // Outer origin diagnostics still identify both targets; shorten only this duplicate display.
      for (const target of targets) {
        for (const field of ["module", "symbol"] as const) {
          if (target.origin[field].length > 48) {
            target.origin[field] = `${target.origin[field].slice(0, 45)}...`;
          }
        }
      }
    }
    return Buffer.byteLength(JSON.stringify(value), "utf8") <= 4096
      ? value
      : { unavailable: true, reason: "pre-admission size limit" };
  } catch {
    return { unavailable: true };
  }
}

/** Render genuine requested-target evidence, preserving summary/negative evidence before context. */
function compatibilityOriginDiagnostics(params: {
  legacyChunk: string;
  legacyExport: string;
  recordedOrigin: UpdateCompatibilityOrigin;
  currentOrigin: UpdateCompatibilityOrigin;
  index: CompatibilityDiagnosticIndex;
  preAdmission: CompatibilityPreAdmission;
  distDir: string;
  graph: ModuleGraph;
}): string {
  try {
    const origins = [params.currentOrigin, params.recordedOrigin];
    const targets = origins
      .filter(
        (origin, position) =>
          origins.findIndex(
            (other) => diagnosticOriginKey(other) === diagnosticOriginKey(origin),
          ) === position,
      )
      .map((origin) => {
        const target = params.index.get(diagnosticOriginKey(origin));
        return {
          origin: {
            module: diagnosticModule(origin.module),
            symbol: diagnosticText(origin.symbol),
          },
          roles: [
            diagnosticOriginKey(origin) === diagnosticOriginKey(params.currentOrigin)
              ? "current"
              : undefined,
            diagnosticOriginKey(origin) === diagnosticOriginKey(params.recordedOrigin)
              ? "recorded"
              : undefined,
          ].filter((role) => role !== undefined),
          inspectedFiles: target?.inspectedFiles ?? 0,
          candidateFilesExamined: target?.candidateFilesExamined ?? 0,
          ownerScopeOutcome: target?.inspectedFiles
            ? "inspected"
            : target?.candidateFilesExamined && target.collectionFailures === 0
              ? "no owner-or-positive-binding in examined candidate metadata"
              : "not-inspected",
          collectionFailures: target?.collectionFailures ?? 0,
          exact: target?.exact,
          rawCounts: target?.rawCounts,
          eligibleRows: target?.eligibleRows ?? 0,
          rawInspectionComplete: target !== undefined && target.collectionFailures === 0,
          resolutions: target?.resolutions,
          requestedNameMetadataOutcome: !target?.inspectedFiles
            ? "not-inspected"
            : Object.values(target.exact).some((count) => count > 0)
              ? "found"
              : target.collectionFailures > 0
                ? "not-inspected-fully"
                : "absent-in-inspected-metadata",
          files: (target?.files ?? []).map((file) =>
            Object.assign({}, file, { rows: [...file.rows] }),
          ),
        };
      });
    const preAdmission = compatibilityPreAdmissionDiagnostics(
      params.preAdmission,
      origins,
      params.distDir,
      params.graph,
    );
    const encode = (truncated: boolean) =>
      JSON.stringify({
        legacyChunk: diagnosticText(params.legacyChunk),
        legacyExport: diagnosticText(params.legacyExport),
        limits: { filesPerTarget: 3, rowsPerFile: 6, fieldCodeUnits: 128, utf8Bytes: 8192 },
        truncated,
        absenceScope:
          "Exact requested name/origin in inspected raw metadata, not semantic export absence",
        preAdmission,
        targets: targets.map((target) => ({
          ...target,
          retainedFiles: target.files.length,
          omittedFiles: target.inspectedFiles - target.files.length,
          retainedRows: target.files.reduce((sum, file) => sum + file.rows.length, 0),
          omittedRows:
            target.eligibleRows - target.files.reduce((sum, file) => sum + file.rows.length, 0),
          files: target.files.map((file) => ({
            ...file,
            retainedRows: file.rows.length,
            omittedRows: file.eligibleRows - file.rows.length,
            rows: file.rows.map((row) => row.detail),
          })),
        })),
      });
    let truncated =
      ("truncated" in preAdmission && preAdmission.truncated) ||
      origins.some((origin) => origin.module.length > 128 || origin.symbol.length > 128) ||
      targets.some(
        (target) =>
          target.inspectedFiles > target.files.length ||
          target.collectionFailures > 0 ||
          target.files.some(
            (file) => file.eligibleRows > file.rows.length || file.fieldsMayBeTruncated,
          ),
      );
    let encoded = encode(truncated);
    // At most 2 targets * 3 files * 6 rows: deterministic bounded reductions, never summary deletion.
    for (
      let reductions = 0;
      Buffer.byteLength(encoded, "utf8") > 8192 && reductions < 48;
      reductions++
    ) {
      truncated = true;
      const rowFile = targets
        .flatMap((target) => target.files)
        .filter((file) => file.rows.length > 1)
        .toSorted(
          (left, right) => left.rank - right.rank || diagnosticCompare(right.file, left.file),
        )[0];
      if (rowFile) {
        rowFile.rows.pop();
      } else {
        const target = targets.toReversed().find((entry) => entry.files.length > 1);
        if (target) {
          target.files.pop();
        } else {
          const remainingRow = targets
            .flatMap((entry) => entry.files)
            .find((file) => file.rows.length > 0);
          if (remainingRow) {
            remainingRow.rows.pop();
          } else {
            const remainingFile = targets.toReversed().find((entry) => entry.files.length > 0);
            if (!remainingFile) {
              return JSON.stringify({ unavailable: true, reason: "diagnostic size limit" });
            }
            remainingFile.files.pop();
          }
        }
      }
      encoded = encode(truncated);
    }
    return Buffer.byteLength(encoded, "utf8") <= 8192
      ? encoded
      : JSON.stringify({ unavailable: true, reason: "diagnostic size limit" });
  } catch {
    return JSON.stringify({ unavailable: true });
  }
}

/** Generate only recorded hashed paths; existing public entrypoints remain build-owned. */
export function writeUpdateCompatibilityChunks(params: {
  distDir: string;
  sourceDir: string;
  inventory: UpdateCompatibilityInventory;
}): string[] {
  const distDir = path.resolve(params.distDir);
  using parser = createNativeTypeScriptParser({ cwd: params.sourceDir });
  const graph = new ModuleGraph(parser);
  const sourceGraph = new ModuleGraph(parser, params.sourceDir);
  const required = collectRequiredCompatibilityChunks(params.inventory.releases);
  const origins = new Map<string, UpdateCompatibilityOrigin>();
  for (const chunk of required) {
    for (const entry of chunk.exports) {
      const origin = currentOrigin(entry.origin, params.sourceDir, sourceGraph);
      origins.set(`${entry.origin.module}:${entry.origin.symbol}`, origin);
    }
  }
  const ownerModules = new Set([...origins.values()].map((origin) => origin.module));
  const candidates = new Map<string, Map<string, { file: string; exported: string }>>();
  const diagnosticIndex = createCompatibilityDiagnosticIndex([
    ...origins.values(),
    ...required.flatMap((chunk) => chunk.exports.map((entry) => entry.origin)),
  ]);
  const preAdmission = createCompatibilityPreAdmission(diagnosticIndex, ownerModules.size);
  for (const file of moduleFiles(distDir, preAdmission.enumeration)) {
    const relative = portable(path.relative(distDir, file));
    // Retained config repairs and the one-shot native hook relay are built
    // separately from the updater's runtime graph; their copies of shared
    // modules are not bridge candidates.
    if (
      relative.startsWith("extensions/") ||
      relative.startsWith("plugin-sdk/") ||
      relative.startsWith("config-doctor/") ||
      relative.startsWith("native-hook-relay/")
    ) {
      recordCompatibilityPreAdmission(preAdmission, relative, undefined, ownerModules);
      continue;
    }
    const source = fs.readFileSync(file, "utf8");
    const compatibilityShim = isUpdateCompatibilityChunk(source);
    // Independent graphs were excluded above. Literal owner text only preselects a bounded parse.
    const ownerSections =
      !compatibilityShim && [...ownerModules].some((owner) => source.includes(owner))
        ? graph.syntax(file, source).ownerSections
        : [];
    recordCompatibilityPreAdmission(
      preAdmission,
      relative,
      source,
      ownerModules,
      compatibilityShim,
      ownerSections,
    );
    if (
      compatibilityShim ||
      !ownerSections.some(
        (section) => section.module !== undefined && ownerModules.has(section.module),
      )
    ) {
      continue;
    }
    for (const exported of graph.names(file)) {
      const binding = graph.binding(file, exported);
      const origin = binding?.origin;
      if (!binding || binding.kind !== "file" || !origin) {
        continue;
      }
      const key = `${origin.module}:${origin.symbol}`;
      const matches = candidates.get(key) ?? new Map<string, { file: string; exported: string }>();
      const bindingKey = `${binding.file}:${binding.symbol}`;
      const previous = matches.get(bindingKey);
      // Prefer the declaration's own export; sorted files/names break alias ties.
      if (!previous || (file === binding.file && previous.file !== relative)) {
        matches.set(bindingKey, { file: relative, exported });
      }
      candidates.set(key, matches);
    }
    recordCompatibilityDiagnosticFile({ index: diagnosticIndex, distDir, file, source, graph });
  }
  const outputs = new Map<string, string>();
  for (const chunk of required) {
    const destination = path.join(distDir, chunk.path);
    const existing =
      fs.existsSync(destination) &&
      !isUpdateCompatibilityChunk(fs.readFileSync(destination, "utf8"));
    if (existing) {
      const names = graph.names(destination);
      for (const entry of chunk.exports) {
        if (!names.includes(entry.exported)) {
          throw new Error(
            `Existing update compatibility target ${chunk.path} lacks ${entry.exported}`,
          );
        }
        if (HASHED_CHUNK.test(chunk.path)) {
          const actual = graph.origin(destination, entry.exported);
          const expected = origins.get(`${entry.origin.module}:${entry.origin.symbol}`)!;
          if (actual?.module !== expected.module || actual?.symbol !== expected.symbol) {
            throw new Error(
              `Existing update compatibility target ${chunk.path}:${entry.exported} has no equivalent source origin`,
            );
          }
        }
      }
      continue;
    }
    if (!HASHED_CHUNK.test(chunk.path)) {
      throw new Error(
        `Missing public update compatibility target ${chunk.path}; restore its canonical build output`,
      );
    }
    const lines = [UPDATE_COMPATIBILITY_CHUNK_HEADER];
    for (const entry of chunk.exports) {
      const origin = origins.get(`${entry.origin.module}:${entry.origin.symbol}`)!;
      const matches = [...(candidates.get(`${origin.module}:${origin.symbol}`)?.values() ?? [])];
      const match = matches[0];
      if (matches.length !== 1 || !match) {
        throw new Error(
          `Cannot bridge ${chunk.path} export ${entry.exported} (${entry.origin.module}:${entry.origin.symbol}): ${matches.length ? `ambiguous current exports ${matches.map((candidate) => `${candidate.file}:${candidate.exported}`).join(", ")}` : "no equivalent current export"}` +
            `\nCompatibility origin diagnostics: ${compatibilityOriginDiagnostics({
              legacyChunk: chunk.path,
              legacyExport: entry.exported,
              recordedOrigin: entry.origin,
              currentOrigin: origin,
              index: diagnosticIndex,
              preAdmission,
              distDir,
              graph,
            })}`,
        );
      }
      let specifier = portable(
        path.relative(path.dirname(destination), path.join(distDir, match.file)),
      );
      if (!specifier.startsWith(".")) {
        specifier = `./${specifier}`;
      }
      lines.push(
        `export { ${match.exported} as ${entry.exported} } from ${JSON.stringify(specifier)};`,
      );
    }
    const contents = `${lines.join("\n")}\n`;
    outputs.set(chunk.path, contents);
  }
  // Finish all mappings before writing any compatibility output.
  for (const [relative, contents] of outputs) {
    const destination = path.join(distDir, relative);
    fs.mkdirSync(path.dirname(destination), { recursive: true });
    if (!fs.existsSync(destination) || fs.readFileSync(destination, "utf8") !== contents) {
      fs.writeFileSync(destination, contents);
    }
  }
  fs.writeFileSync(
    path.join(distDir, UPDATE_COMPATIBILITY_INVENTORY_FILE),
    `${JSON.stringify(params.inventory, null, 2)}\n`,
  );
  return [...outputs.keys()].toSorted();
}
