// Native suites need a clean Node process even when the tooling shard runs under Bun.
export const dependencyNodeOwner = "test/scripts/native-security.test.ts";
export const dependencyNodeSuites = [
  "test/body-parser-security.test.mjs",
  "test/canvas-widget-input-regression.test.mjs",
  "test/discord-native-zod-regression.test.mjs",
  "test/http-cache-semantics-compat.test.mjs",
  "test/mcp-nowistay-schema-compatibility.test.mjs",
  "test/mcp-nowistay-sdk-regression.test.mjs",
  "test/msal-parent-compat.test.mjs",
  "test/undici-security.test.mjs",
  "test/zod-container-bounds.test.mjs",
] as const;

// Keep the owner selectable on deletion. Its test will report the missing suite.
export function dependencyNodeTarget(file: string): string {
  return file === "test/scripts/dependency-node-suites.test.ts" ||
    dependencyNodeSuites.some((suite) => file === suite)
    ? dependencyNodeOwner
    : file;
}
