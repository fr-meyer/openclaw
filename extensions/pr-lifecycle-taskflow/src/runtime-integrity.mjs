import { createHash } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { HTTP_SOURCE_PATH, INDEX_SOURCE_PATH, RUNTIME_SOURCE_PATH } from "./runtime-foundation.mjs";

const SOURCE_ROOT_DIR = dirname(INDEX_SOURCE_PATH);
const RUNTIME_SOURCE_PATHS = [
  fileURLToPath(new URL("./runtime.mjs", import.meta.url)),
  fileURLToPath(new URL("./runtime-foundation.mjs", import.meta.url)),
  fileURLToPath(new URL("./runtime-remediation.mjs", import.meta.url)),
  fileURLToPath(new URL("./runtime-remediation-primitives.mjs", import.meta.url)),
  fileURLToPath(new URL("./runtime-integrity.mjs", import.meta.url)),
  fileURLToPath(new URL("./runtime-merge-gates.mjs", import.meta.url)),
  fileURLToPath(new URL("./runtime-merge.mjs", import.meta.url)),
  fileURLToPath(new URL("./runtime-config.mjs", import.meta.url)),
  fileURLToPath(new URL("./runtime-state-effects.mjs", import.meta.url)),
  fileURLToPath(new URL("./runtime-state-primitives.mjs", import.meta.url)),
  fileURLToPath(new URL("./runtime-contention.mjs", import.meta.url)),
  fileURLToPath(new URL("./runtime-workspace.mjs", import.meta.url)),
  fileURLToPath(new URL("./runtime-workspace-primitives.mjs", import.meta.url)),
  fileURLToPath(new URL("./runtime-dispatch.mjs", import.meta.url)),
  fileURLToPath(new URL("./runtime-worker-orchestration.mjs", import.meta.url)),
  fileURLToPath(new URL("./runtime-ingest.mjs", import.meta.url)),
  fileURLToPath(new URL("./runtime-status.mjs", import.meta.url)),
  fileURLToPath(new URL("./runtime-status-primitives.mjs", import.meta.url)),
  fileURLToPath(new URL("./runtime-tools.mjs", import.meta.url)),
  fileURLToPath(new URL("./runtime-registration.mjs", import.meta.url)),
  fileURLToPath(new URL("./runtime-testing.mjs", import.meta.url)),
];
const CONTROLLER_SOURCE_PATHS = [
  fileURLToPath(new URL("./controller.mjs", import.meta.url)),
  fileURLToPath(new URL("./controller-constants.mjs", import.meta.url)),
  fileURLToPath(new URL("./controller-policy.mjs", import.meta.url)),
  fileURLToPath(new URL("./controller-validation.mjs", import.meta.url)),
  fileURLToPath(new URL("./controller-events.mjs", import.meta.url)),
  fileURLToPath(new URL("./controller-state.mjs", import.meta.url)),
  fileURLToPath(new URL("./controller-workers.mjs", import.meta.url)),
  fileURLToPath(new URL("./controller-recovery.mjs", import.meta.url)),
];
const EXECUTABLE_SOURCE_PATHS = [
  INDEX_SOURCE_PATH,
  ...RUNTIME_SOURCE_PATHS,
  ...CONTROLLER_SOURCE_PATHS,
  HTTP_SOURCE_PATH,
];

export function isDisposableRuntimePath(value) {
  const normalizedPath = typeof value === "string" ? value.replaceAll("\\", "/") : "";
  return (
    normalizedPath.includes("/.openclaw/tmp/") ||
    normalizedPath.includes("/.openclaw/worktrees/") ||
    normalizedPath.startsWith("/tmp/")
  );
}

export function hashSourceFile(path, reader) {
  return createHash("sha256").update(reader(path)).digest("hex");
}

export function executableSourceSet(options = {}) {
  const reader = options.readFileSync ?? readFileSync;
  const modules = {
    index: hashSourceFile(INDEX_SOURCE_PATH, reader),
    runtime: createHash("sha256")
      .update(
        RUNTIME_SOURCE_PATHS
          .map(
            (path) =>
              path.slice(path.lastIndexOf("/") + 1) + ":" + hashSourceFile(path, reader) + "\n",
          )
          .join(""),
      )
      .digest("hex"),
    controller: createHash("sha256")
      .update(
        CONTROLLER_SOURCE_PATHS
          .map(
            (path) =>
              path.slice(path.lastIndexOf("/") + 1) + ":" + hashSourceFile(path, reader) + "\n",
          )
          .join(""),
      )
      .digest("hex"),
    http: hashSourceFile(HTTP_SOURCE_PATH, reader),
  };
  return {
    path: RUNTIME_SOURCE_PATH,
    modules,
    sha256: createHash("sha256")
      .update(
        `index:${modules.index}\nruntime:${modules.runtime}\n` +
          `controller:${modules.controller}\nhttp:${modules.http}\n`,
      )
      .digest("hex"),
    durable: !isDisposableRuntimePath(RUNTIME_SOURCE_PATH),
  };
}

// Join the actual registered API to the same entry/root and every file we hash.
// A wrapper importing this registration function must not borrow its source pin.
function registeredSourceProvenance(options) {
  const result = {
    source: INDEX_SOURCE_PATH,
    rootDir: SOURCE_ROOT_DIR,
    durable: false,
    verified: false,
  };
  if (
    options.registeredSource !== INDEX_SOURCE_PATH ||
    options.registeredRootDir !== SOURCE_ROOT_DIR
  ) {
    return result;
  }
  try {
    const canonicalRoot = realpathSync(SOURCE_ROOT_DIR);
    const canonicalEntry = realpathSync(INDEX_SOURCE_PATH);
    const canonicalRuntime = realpathSync(RUNTIME_SOURCE_PATH);
    if (
      realpathSync(options.registeredRootDir) !== canonicalRoot ||
      realpathSync(options.registeredSource) !== canonicalEntry ||
      canonicalEntry !== join(canonicalRoot, "index.mjs") ||
      canonicalRuntime !== join(canonicalRoot, "src", "runtime.mjs")
    ) {
      return result;
    }
    let durable = !isDisposableRuntimePath(canonicalRoot);
    for (const sourcePath of EXECUTABLE_SOURCE_PATHS) {
      const relativePath = relative(SOURCE_ROOT_DIR, sourcePath);
      const canonicalPath = realpathSync(sourcePath);
      if (
        !relativePath ||
        isAbsolute(relativePath) ||
        relativePath.split(sep).includes("..") ||
        canonicalPath !== join(canonicalRoot, relativePath)
      ) {
        return result;
      }
      durable &&=
        !isDisposableRuntimePath(sourcePath) && !isDisposableRuntimePath(canonicalPath);
    }
    return { ...result, durable, verified: true };
  } catch {
    // Missing, unreadable or redirected registration/source paths never enable.
    return result;
  }
}

export function runtimeSourceIntegrity(expectedPath, expectedSha256, options = {}) {
  const source = executableSourceSet(options);
  const registration = registeredSourceProvenance(options);
  return {
    path: source.path,
    sha256: source.sha256,
    modules: source.modules,
    durable: source.durable && registration.durable,
    registration,
    verified:
      typeof expectedPath === "string" &&
      expectedPath === source.path &&
      typeof expectedSha256 === "string" &&
      expectedSha256 === source.sha256 &&
      registration.verified &&
      ((source.durable && registration.durable) || options.allowDisposable === true),
  };
}
