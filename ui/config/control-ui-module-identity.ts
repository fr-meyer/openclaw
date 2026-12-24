import fs from "node:fs";
import path from "node:path";

export type ModuleKey = (id: string) => string;

const numericVersionPart = "(?:0|[1-9][0-9]*)";
const prereleaseIdentifier = `(?:${numericVersionPart}|[0-9]*[A-Za-z-][0-9A-Za-z-]*)`;
const buildIdentifier = "[0-9A-Za-z-]+";
const packageVersionPattern = new RegExp(
  `^${numericVersionPart}\\.${numericVersionPart}\\.${numericVersionPart}` +
    `(?:-${prereleaseIdentifier}(?:\\.${prereleaseIdentifier})*)?` +
    `(?:\\+${buildIdentifier}(?:\\.${buildIdentifier})*)?$`,
  "u",
);

function installedPnpmPackage(id: string): { name: string; version: string } | undefined {
  const physical = id.replace(/[?#].*$/u, "").replace(/\\/g, "/");
  const match = /^(.*\/node_modules\/\.pnpm\/[^/]+\/node_modules\/)((?:@[^/]+\/)?[^/]+)\/.+$/u.exec(
    physical,
  );
  const prefix = match?.[1];
  const name = match?.[2];
  if (!prefix || !name) {
    return undefined;
  }
  try {
    const manifest = JSON.parse(
      fs.readFileSync(path.join(prefix, name, "package.json"), "utf8"),
    ) as {
      name?: unknown;
      version?: unknown;
    };
    if (
      manifest.name === name &&
      typeof manifest.version === "string" &&
      manifest.version.trim() === manifest.version &&
      packageVersionPattern.test(manifest.version)
    ) {
      return { name, version: manifest.version };
    }
  } catch {
    // Unknown identities still fail the existing ambiguity check.
  }
  return undefined;
}

export function isControlUiHtmlDocumentDecoder(id: string): boolean {
  const physical = id.replace(/\\/g, "/");
  if (!physical.includes("/node_modules/entities/")) {
    return false;
  }
  const provenance = installedPnpmPackage(id);
  return provenance?.name === "entities" && provenance.version === "9.0.0";
}

export function createControlUiModuleKey(ids: Iterable<string>, moduleKey: ModuleKey): ModuleKey {
  const groups = new Map<string, Set<string>>();
  for (const id of ids) {
    const key = moduleKey(id);
    const group = groups.get(key) ?? new Set<string>();
    group.add(id);
    groups.set(key, group);
  }
  // Keep ordinary identities stable. Only disambiguate positively identified,
  // distinct installed versions of the same package.
  const versioned = new Map<string, string>();
  for (const [key, group] of groups) {
    if (group.size === 1) {
      continue;
    }
    const versions = new Set<string>();
    let name: string | undefined;
    for (const id of group) {
      const provenance = installedPnpmPackage(id);
      if (!provenance || (name && provenance.name !== name) || versions.has(provenance.version)) {
        throw new Error(`Ambiguous Control UI module identity: ${key}`);
      }
      name = provenance.name;
      versions.add(provenance.version);
      versioned.set(id, JSON.stringify([key, name, provenance.version]));
    }
  }
  return (id) => versioned.get(id) ?? moduleKey(id);
}
