// Trusted, read-only pnpm lock comparison for the dependency approval guard.
// This is not a vulnerability scanner or a package-manager resolver. A changed
// metadata record is an addition as well as a removal, never a removal waiver.
import { createHash } from "node:crypto";
import { posix } from "node:path";
import { TextDecoder } from "node:util";
import { isAlias, isMap, isScalar, isSeq, parseAllDocuments } from "yaml";
export class NativeDependencyDataError extends Error {}

const maxLockBytes = 2 * 1024 * 1024;
const maxNodes = 250_000;
const directSections = ["dependencies", "devDependencies", "optionalDependencies"];
const toolSections = ["configDependencies", "packageManagerDependencies"];
const edgeSections = ["dependencies", "optionalDependencies"];
const rootFields = [
  "lockfileVersion",
  "importers",
  "packages",
  "snapshots",
  "settings",
  "overrides",
  "patchedDependencies",
  "packageExtensionsChecksum",
  "pnpmfileChecksum",
];
const packageFields = [
  "resolution",
  "engines",
  "cpu",
  "os",
  "libc",
  "deprecated",
  "hasBin",
  "peerDependencies",
  "peerDependenciesMeta",
  "dependenciesMeta",
  "bundledDependencies",
];

function invalid(message) {
  throw new NativeDependencyDataError(`Native dependency comparison unavailable: ${message}`);
}

function mapping(value, location, fields) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    invalid(`${location} must be a mapping.`);
  }
  if (fields && Object.keys(value).some((key) => !fields.includes(key))) {
    invalid(`${location} contains unsupported fields.`);
  }
  return value;
}

// Identity text rejects C0 controls but permits DEL. Deprecation text instead
// permits TAB/LF/CR for multiline content and rejects DEL. Inspect UTF-16 code
// units without allocating or changing any accepted string bytes.
function hasDisallowedControl(value, deprecation = false) {
  for (let offset = 0; offset < value.length; offset += 1) {
    const code = value.charCodeAt(offset);
    if (
      (code < 32 && (!deprecation || (code !== 9 && code !== 10 && code !== 13))) ||
      (deprecation && code === 127)
    ) {
      return true;
    }
  }
  return false;
}

function text(value, location) {
  if (typeof value !== "string" || !value || hasDisallowedControl(value)) {
    invalid(`${location} must be nonempty text.`);
  }
  return value;
}

// Deprecation is free text, not an identity, path or dependency specifier.
// Preserve every accepted byte, including legitimate YAML multiline content.
function deprecationText(value) {
  if (
    typeof value !== "string" ||
    Buffer.byteLength(value) > 64 * 1024 ||
    hasDisallowedControl(value, true)
  ) {
    invalid("deprecated metadata must be bounded free text.");
  }
}

function stringMap(value, location) {
  for (const entry of Object.values(mapping(value, location))) {
    text(entry, location);
  }
}

function dependencyMetadata(value) {
  for (const entry of Object.values(mapping(value, "dependency metadata"))) {
    mapping(entry, "dependency metadata entry", ["injected"]);
    if (entry.injected !== undefined && typeof entry.injected !== "boolean") {
      invalid("invalid injected flag.");
    }
  }
}

function validateConfiguration(lock) {
  if (lock.settings !== undefined) {
    const settings = mapping(lock.settings, "settings", [
      "autoInstallPeers",
      "excludeLinksFromLockfile",
    ]);
    for (const value of Object.values(settings)) {
      if (typeof value !== "boolean") {
        invalid("unsupported lockfile setting.");
      }
    }
  }
  if (lock.overrides !== undefined) {
    stringMap(lock.overrides, "overrides");
  }
  for (const field of ["packageExtensionsChecksum", "pnpmfileChecksum"]) {
    if (lock[field] !== undefined) {
      text(lock[field], field);
    }
  }
  if (lock.patchedDependencies !== undefined) {
    for (const patch of Object.values(mapping(lock.patchedDependencies, "patches"))) {
      if (typeof patch === "string") {
        text(patch, "patch hash");
      } else {
        mapping(patch, "patch", ["hash", "path"]);
        text(patch.hash, "patch hash");
        text(patch.path, "patch path");
      }
    }
  }
}

function validatePackage(metadata) {
  for (const field of ["cpu", "os", "libc", "bundledDependencies"]) {
    if (
      metadata[field] !== undefined &&
      (!Array.isArray(metadata[field]) ||
        metadata[field].some((value) => typeof value !== "string"))
    ) {
      invalid("invalid package list metadata.");
    }
  }
  if (metadata.hasBin !== undefined && typeof metadata.hasBin !== "boolean") {
    invalid("invalid hasBin flag.");
  }
  if (metadata.deprecated !== undefined) {
    deprecationText(metadata.deprecated);
  }
  for (const field of ["engines", "peerDependencies"]) {
    if (metadata[field] !== undefined) {
      stringMap(metadata[field], field);
    }
  }
  if (metadata.peerDependenciesMeta !== undefined) {
    for (const peer of Object.values(mapping(metadata.peerDependenciesMeta, "peer metadata"))) {
      mapping(peer, "peer metadata entry", ["optional"]);
      if (typeof peer.optional !== "boolean") {
        invalid("invalid optional peer flag.");
      }
    }
  }
  if (metadata.dependenciesMeta !== undefined) {
    dependencyMetadata(metadata.dependenciesMeta);
  }
}

function canonical(value) {
  if (Array.isArray(value)) {
    return `[${value.map(canonical).join(",")}]`;
  }
  if (value && typeof value === "object") {
    return `{${Object.keys(value)
      .toSorted()
      .map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

function decodeDocuments(source) {
  if (typeof source !== "string" || Buffer.byteLength(source) > maxLockBytes) {
    invalid("lockfile exceeds the supported size.");
  }
  const documents = parseAllDocuments(source, { uniqueKeys: true, strict: true, version: "1.2" });
  if (documents.length < 1 || documents.length > 2) {
    invalid("unsupported document count.");
  }
  let nodes = 0;
  const decode = (node, depth = 0) => {
    if (++nodes > maxNodes || depth > 64) {
      invalid("lockfile structure exceeds the supported limit.");
    }
    if (!node || isAlias(node) || node.anchor || node.tag) {
      invalid("missing nodes, aliases, anchors and explicit tags are unsupported.");
    }
    if (isMap(node)) {
      const result = Object.create(null);
      for (const pair of node.items) {
        if (
          !isScalar(pair.key) ||
          pair.key.tag ||
          pair.key.anchor ||
          typeof pair.key.value !== "string"
        ) {
          invalid("mapping keys must be strings.");
        }
        const key = text(pair.key.value, "mapping key");
        if (Object.hasOwn(result, key)) {
          invalid("duplicate mapping key.");
        }
        result[key] = decode(pair.value, depth + 1);
      }
      return result;
    }
    if (isSeq(node)) {
      return node.items.map((entry) => decode(entry, depth + 1));
    }
    if (
      !isScalar(node) ||
      (node.value !== null && !["string", "number", "boolean"].includes(typeof node.value))
    ) {
      invalid("unsupported scalar.");
    }
    if (typeof node.value === "number" && !Number.isFinite(node.value)) {
      invalid("nonfinite scalar.");
    }
    return node.value;
  };
  return documents.map((document) => {
    if (
      document.errors.length ||
      document.warnings.length ||
      document.directives.yaml.version !== "1.2"
    ) {
      invalid("invalid, ambiguous or unsupported YAML.");
    }
    return mapping(decode(document.contents), "lockfile", rootFields);
  });
}

function packageIdentity(value, packages) {
  text(value, "package identity");
  // Deliberately limited to registry identities. Git/file/tarball identities
  // need a separately qualified resolver, not a guessed safe classification.
  const base = value.split("(", 1)[0];
  if (!/^(?:@[^/@()\s]+\/)?[^/@()\s]+@\d+\.\d+\.\d+(?:[-+][a-zA-Z0-9._+-]+)?$/u.test(base)) {
    invalid("unsupported package identity.");
  }
  if (value.length > 8192) {
    invalid("invalid peer context.");
  }
  if (packages && !Object.hasOwn(packages, base)) {
    invalid("peer context package metadata is missing.");
  }
  const contexts = new Set();
  let depth = 0;
  let start = base.length;
  for (let offset = base.length; offset < value.length; offset += 1) {
    const character = value[offset];
    if (character === "(") {
      depth += 1;
    } else if (character === ")") {
      depth -= 1;
      if (depth === 0) {
        const context = value.slice(start + 1, offset);
        const patch = /^patch_hash=[a-f0-9]{64}$/u.test(context);
        const peer = patch ? "patch_hash" : packageIdentity(context, packages);
        const name = patch ? peer : peer.slice(0, peer.lastIndexOf("@"));
        if (contexts.has(name)) {
          invalid("duplicate peer context.");
        }
        contexts.add(name);
        start = offset + 1;
      }
    } else if (depth === 0) {
      invalid("invalid peer context.");
    }
    if (depth < 0 || depth > 32) {
      invalid("invalid peer context nesting.");
    }
  }
  if (depth !== 0) {
    invalid("invalid peer context.");
  }
  return base;
}

function graph(documents) {
  const atoms = new Map();
  const put = (document, kind, name, value) => {
    const identity = canonical([document, kind, name, value]);
    atoms.set(identity, { name: `${kind}: ${name}`, document });
  };
  documents.forEach((lock, index) => {
    if (lock.lockfileVersion !== "9.0") {
      invalid("only pnpm lockfileVersion 9.0 is supported.");
    }
    validateConfiguration(lock);
    const importers = mapping(lock.importers, "importers");
    const packages = mapping(lock.packages, "packages");
    const snapshots = mapping(lock.snapshots, "snapshots");
    if (!Object.hasOwn(importers, ".")) {
      invalid("root importer is missing.");
    }
    const tooling = documents.length === 2 && index === 0;
    if (
      tooling &&
      (Object.keys(importers).length !== 1 ||
        !Object.hasOwn(importers["."], "packageManagerDependencies"))
    ) {
      invalid("unsupported pnpm tooling document.");
    }
    // Configuration is indivisible: deleting a setting/override/checksum is
    // not a dependency removal and cannot enable a removal-only exemption.
    const config = Object.fromEntries(
      Object.entries(lock).filter(([key]) => !["importers", "packages", "snapshots"].includes(key)),
    );
    put(index, "configuration", "lockfile", config);
    const snapshotPackages = new Set();
    for (const [identity, snapshot] of Object.entries(snapshots)) {
      const base = packageIdentity(identity, packages);
      if (!Object.hasOwn(packages, base)) {
        invalid("snapshot package metadata is missing.");
      }
      snapshotPackages.add(base);
      mapping(snapshot, "snapshot", [...edgeSections, "optional", "transitivePeerDependencies"]);
      if (snapshot.optional !== undefined && typeof snapshot.optional !== "boolean") {
        invalid("invalid optional flag.");
      }
      if (
        snapshot.transitivePeerDependencies !== undefined &&
        (!Array.isArray(snapshot.transitivePeerDependencies) ||
          snapshot.transitivePeerDependencies.some((entry) => typeof entry !== "string"))
      ) {
        invalid("invalid transitive peer metadata.");
      }
      put(
        index,
        "snapshot",
        identity,
        Object.fromEntries(Object.entries(snapshot).filter(([key]) => !edgeSections.includes(key))),
      );
    }
    for (const [identity, metadata] of Object.entries(packages)) {
      if (packageIdentity(identity) !== identity || !snapshotPackages.has(identity)) {
        invalid("package snapshot is missing.");
      }
      mapping(metadata, "package metadata", packageFields);
      validatePackage(metadata);
      const resolution = mapping(metadata.resolution, "package resolution", [
        "integrity",
        "tarball",
      ]);
      if (
        typeof resolution.integrity !== "string" ||
        !/^sha(?:256|384|512)-[A-Za-z0-9+/]+={0,2}$/u.test(resolution.integrity)
      ) {
        invalid("registry package integrity is missing or unsupported.");
      }
      const [algorithm, digest] = resolution.integrity.split("-");
      const decoded = Buffer.from(digest, "base64");
      if (
        decoded.length !== Number(algorithm.slice(3)) / 8 ||
        decoded.toString("base64") !== digest
      ) {
        invalid("registry integrity digest is malformed.");
      }
      if (resolution.tarball !== undefined) {
        const source = text(resolution.tarball, "tarball");
        if (!URL.canParse(source)) {
          invalid("unsupported tarball URL.");
        }
        const url = new URL(source);
        if (url.protocol !== "https:" || url.username || url.password || url.hash) {
          invalid("unsupported tarball URL.");
        }
      }
      put(index, "package", identity, metadata);
    }
    const reference = (name, version, importer) => {
      text(name, "dependency name");
      text(version, "dependency version");
      if (version.startsWith("link:")) {
        if (importer === undefined || tooling) {
          invalid("unsupported link reference.");
        }
        const link = text(version.slice(5), "workspace link");
        if (posix.isAbsolute(link) || link.includes("\\")) {
          invalid("unsupported workspace link.");
        }
        const target = posix.normalize(posix.join(importer, link));
        if (target.startsWith("../") || !Object.hasOwn(importers, target)) {
          invalid("workspace link target is missing.");
        }
        return;
      }
      // pnpm aliases retain the actual target name in the version string.
      const candidates = [`${name}@${version}`, version].filter((key) =>
        Object.hasOwn(snapshots, key),
      );
      if (candidates.length !== 1) {
        invalid("dependency target is missing or ambiguous.");
      }
    };
    for (const [importer, data] of Object.entries(importers)) {
      if (
        importer !== "." &&
        (posix.normalize(importer) !== importer ||
          importer.startsWith("../") ||
          posix.isAbsolute(importer))
      ) {
        invalid("unsupported importer path.");
      }
      mapping(data, "importer", tooling ? toolSections : [...directSections, "dependenciesMeta"]);
      if (data.dependenciesMeta !== undefined) {
        dependencyMetadata(data.dependenciesMeta);
      }
      put(index, "importer", importer, data.dependenciesMeta ?? {});
      for (const section of tooling ? toolSections : directSections) {
        const dependencies = mapping(
          data[section] === undefined ? {} : data[section],
          "direct dependencies",
        );
        for (const [name, dependency] of Object.entries(dependencies)) {
          mapping(dependency, "direct dependency", ["specifier", "version"]);
          text(dependency.specifier, "dependency specifier");
          reference(name, dependency.version, importer);
          put(index, `${section} edge`, `${importer} -> ${name}`, dependency);
        }
      }
    }
    for (const [identity, snapshot] of Object.entries(snapshots)) {
      for (const section of edgeSections) {
        const dependencies = mapping(
          snapshot[section] === undefined ? {} : snapshot[section],
          "snapshot dependencies",
        );
        for (const [name, version] of Object.entries(dependencies)) {
          reference(name, version);
          put(index, `${section} edge`, `${identity} -> ${name}`, version);
        }
      }
    }
  });
  return atoms;
}

export function comparePnpmLockfiles(baseSource, headSource, manifest = "pnpm-lock.yaml") {
  const baseDocuments = decodeDocuments(baseSource);
  const headDocuments = decodeDocuments(headSource);
  if (baseDocuments.length !== headDocuments.length) {
    invalid("pnpm document layout changed.");
  }
  const base = graph(baseDocuments);
  const head = graph(headDocuments);
  const changes = [];
  for (const [before, after, change_type] of [
    [base, head, "removed"],
    [head, base, "added"],
  ]) {
    for (const [identity, record] of before) {
      if (!after.has(identity)) {
        changes.push({ change_type, name: record.name, manifest });
      }
    }
  }
  return changes;
}

// The Contents API may dereference repository symlinks while returning type
// "file". Inspect exact nonrecursive trees first, never follow such a link.
async function lockfileBlobAtRef(api, { owner, repo, path, ref }) {
  const commit = await api.request(`/repos/${owner}/${repo}/git/commits/${ref}`);
  if (commit?.sha !== ref || !/^[a-f0-9]{40}$/u.test(commit.tree?.sha ?? "")) {
    invalid("immutable commit tree is missing.");
  }
  let treeSha = commit.tree.sha;
  const segments = path.split("/");
  if (segments.length > 16) {
    invalid("lockfile path is too deep.");
  }
  for (const [index, segment] of segments.entries()) {
    const tree = await api.request(`/repos/${owner}/${repo}/git/trees/${treeSha}`);
    if (tree?.sha !== treeSha || tree.truncated !== false || !Array.isArray(tree.tree)) {
      invalid("repository tree is missing or truncated.");
    }
    const matches = tree.tree.filter((entry) => entry.path === segment);
    const entry = matches[0];
    if (matches.length !== 1 || !/^[a-f0-9]{40}$/u.test(entry?.sha ?? "")) {
      invalid("lockfile tree entry is missing or ambiguous.");
    }
    if (index === segments.length - 1) {
      if (entry.type !== "blob" || !["100644", "100755"].includes(entry.mode)) {
        invalid("lockfile must be a regular repository file.");
      }
      return entry.sha;
    }
    if (entry.type !== "tree" || entry.mode !== "040000") {
      invalid("lockfile parent is not a tree.");
    }
    treeSha = entry.sha;
  }
  return invalid("lockfile path is missing.");
}

async function readLockfile(api, { owner, repo, path, ref }) {
  if (!/^[a-f0-9]{40}$/u.test(ref ?? "")) {
    invalid("immutable ref is missing.");
  }
  const expectedBlob = await lockfileBlobAtRef(api, { owner, repo, path, ref });
  const encodedPath = path.split("/").map(encodeURIComponent).join("/");
  const file = await api.request(`/repos/${owner}/${repo}/contents/${encodedPath}?ref=${ref}`);
  if (
    !file ||
    file.type !== "file" ||
    file.path !== path ||
    file.sha !== expectedBlob ||
    !Number.isSafeInteger(file.size) ||
    file.size <= 0 ||
    file.size > maxLockBytes
  ) {
    invalid("lockfile metadata is incomplete or unsupported.");
  }
  const blob =
    file.encoding === "base64"
      ? file
      : await api.request(`/repos/${owner}/${repo}/git/blobs/${file.sha}`);
  if (
    !blob ||
    blob.encoding !== "base64" ||
    typeof blob.content !== "string" ||
    (blob !== file && (blob.sha !== file.sha || blob.size !== file.size))
  ) {
    invalid("lockfile blob is incomplete.");
  }
  const encoded = blob.content.replace(/[\r\n]/gu, "");
  if (
    encoded.length > 4 * Math.ceil(maxLockBytes / 3) ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u.test(encoded)
  ) {
    invalid("invalid base64 lockfile content.");
  }
  const bytes = Buffer.from(encoded, "base64");
  const sha = createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
  if (bytes.length !== file.size || sha !== file.sha) {
    invalid("lockfile blob identity or size mismatch.");
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return invalid("lockfile is not UTF-8.");
  }
}

export async function compareDependencyLockfiles(
  api,
  { owner, repo, baseSha, headSha, lockfileChanges, files },
) {
  if (lockfileChanges.length > 16) {
    invalid("too many changed lockfiles.");
  }
  const changes = [];
  const cache = new Map();
  let reads = 0;
  const boundedApi = {
    request: async (path) => {
      if (!cache.has(path)) {
        if (++reads > 128) {
          invalid("immutable read budget exceeded.");
        }
        cache.set(path, await api.request(path));
      }
      return cache.get(path);
    },
  };
  for (const path of lockfileChanges) {
    // Added/deleted/renamed files and other lock formats require human review;
    // absence is never interpreted as an empty supported graph or scrub permit.
    const matches = files.filter((entry) => entry.filename === path);
    const file = matches[0];
    if (
      typeof path !== "string" ||
      path.includes("\\") ||
      posix.isAbsolute(path) ||
      posix.normalize(path) !== path ||
      path.startsWith("../") ||
      posix.basename(path) !== "pnpm-lock.yaml" ||
      matches.length !== 1 ||
      !file ||
      file.status !== "modified" ||
      file.previous_filename
    ) {
      invalid("only modified, unrenamed pnpm-lock.yaml files are supported.");
    }
    const base = await readLockfile(boundedApi, { owner, repo, path, ref: baseSha });
    const head = await readLockfile(boundedApi, { owner, repo, path, ref: headSha });
    changes.push(...comparePnpmLockfiles(base, head, path));
  }
  return changes;
}
