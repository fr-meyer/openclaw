// Native suites need a clean Node process even when the tooling shard runs under Bun.
export const dependencyNodeOwner = "test/scripts/dependency-node-suites.test.ts";
export const dependencyNodeSuites = [
  "test/body-parser-security.test.mjs",
  "test/discord-native-zod-regression.test.mjs",
  "test/http-cache-semantics-compat.test.mjs",
  "test/mcp-nowistay-schema-compatibility.test.mjs",
  "test/mcp-nowistay-sdk-regression.test.mjs",
  "test/msal-parent-compat.test.mjs",
  "test/undici-security.test.mjs",
  "test/zod-container-bounds.test.mjs",
] as const;
