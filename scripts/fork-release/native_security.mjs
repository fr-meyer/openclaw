/**
 * Security/application integration boundary, NOT a completed security suite.
 *
 * All mandatory source tests and both actual adapters must be joined with their
 * compatible source/dependency owners. This file does not invent replacement
 * tests, mark missing mandatory files optional, or turn discovery into proof.
 */
import { existsSync, realpathSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_SOURCE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

export const NATIVE_SECURITY_ADAPTER = "test/scripts/native-security.test.ts";
export const NATIVE_RUNNER_PROOF = "test/scripts/native-runner.test.ts";
export const OPTIONAL_NATIVE_SECURITY_TEST_FILES = Object.freeze([
  "test/mcp-nowistay-schema-compatibility.test.mjs",
  "test/mcp-nowistay-sdk-regression.test.mjs",
]);
export const NATIVE_SECURITY_TEST_FILES = Object.freeze([
  "test/zod-container-bounds.test.mjs",
  "test/a2ui-native-zod-regression.test.mjs",
  "test/discord-native-zod-regression.test.mjs",
  "test/body-parser-security.test.mjs",
  "test/msal-parent-compat.test.mjs",
  "test/undici-security.test.mjs",
  ...OPTIONAL_NATIVE_SECURITY_TEST_FILES,
]);

export class IncompleteNativeSecurityIntegration extends Error {
  constructor(missing) {
    super(`Native security/application integration incomplete: ${missing.join(", ")}`);
    this.name = "IncompleteNativeSecurityIntegration";
    this.code = "NATIVE_SECURITY_INTEGRATION_INCOMPLETE";
    this.missing = Object.freeze([...missing]);
  }
}

function sourceDirectory(sourceRoot) {
  if (typeof sourceRoot !== "string" || !sourceRoot.trim()) {
    throw new IncompleteNativeSecurityIntegration(["explicit compatible source root"]);
  }
  const root = realpathSync(path.resolve(sourceRoot));
  if (!statSync(root).isDirectory()) {
    throw new Error("Source root must be a directory");
  }
  return root;
}

function ownedFile(root, file) {
  if (!existsSync(path.join(root, file))) {
    return false;
  }
  const actual = realpathSync(path.join(root, file));
  if (!actual.startsWith(root + path.sep) || !statSync(actual).isFile()) {
    throw new Error("Native security source must be a file inside its source root");
  }
  return true;
}

export function nativeSecurityIntegrationStatus(sourceRoot) {
  const root = sourceDirectory(sourceRoot);
  const mandatory = [
    NATIVE_SECURITY_ADAPTER,
    NATIVE_RUNNER_PROOF,
    ...NATIVE_SECURITY_TEST_FILES.filter(
      (file) => !OPTIONAL_NATIVE_SECURITY_TEST_FILES.includes(file),
    ),
  ];
  const ownsLegacyMcp = existsSync(
    path.join(root, "src/agents/mcp-http-tool-schema-compatibility.ts"),
  );
  const optional = OPTIONAL_NATIVE_SECURITY_TEST_FILES.filter(
    (file) => ownsLegacyMcp || existsSync(path.join(root, file)),
  );
  const required = [...mandatory, ...optional];
  const missing = required.filter((file) => !ownedFile(root, file));
  return Object.freeze({
    state: missing.length ? "incomplete_security_application_join" : "source_present_unqualified",
    interfaceComplete: missing.length === 0,
    qualified: false,
    required: Object.freeze(required),
    missing: Object.freeze(missing),
  });
}

export function requireNativeSecurityIntegration(sourceRoot) {
  const status = nativeSecurityIntegrationStatus(sourceRoot);
  if (!status.interfaceComplete) {
    throw new IncompleteNativeSecurityIntegration(status.missing);
  }
  return status;
}

export function nativeSecurityAdapterForPath(file, sourceRoot = DEFAULT_SOURCE_ROOT) {
  if (typeof file !== "string") {
    return null;
  }
  const normalized = file.replaceAll("\\", "/").replace(/^\.\//u, "");
  const mapped =
    normalized === NATIVE_SECURITY_ADAPTER ||
    normalized === "scripts/fork-release/native_tests.mjs" ||
    normalized === "scripts/fork-release/native_security.mjs" ||
    NATIVE_SECURITY_TEST_FILES.includes(normalized);
  if (!mapped) {
    return null;
  }
  const root = sourceDirectory(sourceRoot);
  const missingOwners = [NATIVE_SECURITY_ADAPTER, NATIVE_RUNNER_PROOF].filter(
    (owner) => !ownedFile(root, owner),
  );
  if (missingOwners.length) {
    throw new IncompleteNativeSecurityIntegration(missingOwners);
  }
  return NATIVE_SECURITY_ADAPTER;
}

export function nativeSecurityTargetsForPath(file, sourceRoot = DEFAULT_SOURCE_ROOT) {
  const adapter = nativeSecurityAdapterForPath(file, sourceRoot);
  if (!adapter) {
    return null;
  }
  const normalized = file.replaceAll("\\", "/").replace(/^\.\//u, "");
  return [
    "scripts/fork-release/native_tests.mjs",
    "scripts/fork-release/native_security.mjs",
  ].includes(normalized)
    ? [NATIVE_SECURITY_ADAPTER, NATIVE_RUNNER_PROOF]
    : [adapter];
}

export function listNativeSecurityTests(sourceRoot) {
  const status = requireNativeSecurityIntegration(sourceRoot);
  return status.required.filter((file) => NATIVE_SECURITY_TEST_FILES.includes(file));
}
