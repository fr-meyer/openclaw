// Run in an isolated process with string compilation disabled before package loading.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import "../../../scripts/tsx.mjs";

assert.ok(process.execArgv.includes("--disallow-code-generation-from-strings"));
const reportUrl = new URL("../../../src/boards/board-report.ts", import.meta.url);
assert.equal(createRequire(reportUrl)("zod/package.json").version, "4.6.7");
const { parseBoardReport } = await import("../../../src/boards/board-report.ts");
const { createBoardWidgetPutSnapshot } = await import("../../../src/boards/board-store.ts");
const { executeSessionActorBoardCommand } =
  await import("../../../src/boards/session-actor-board-memory.ts");
const invalid = { name: "BoardValidationError", code: "invalid_operation" };
const text = { type: "text", text: "Ready" };
const metrics = { type: "metrics", items: [{ label: "Total", value: "5" }] };
const chart = { type: "chart", points: [{ label: "Total", value: 5 }] };
const table = { type: "table", columns: ["Total"], rows: [["5"]] };
const links = { type: "links", items: [{ label: "Info", url: "https://example.invalid/" }] };
const report = { blocks: [text, metrics, chart, table, links] };
assert.deepEqual(parseBoardReport(report), report);
const blockLimits = [
  [
    { ...metrics, items: Array.from({ length: 8 }, () => structuredClone(metrics.items[0])) },
    { ...metrics, items: Array.from({ length: 9 }, () => structuredClone(metrics.items[0])) },
  ],
  [
    { ...table, columns: Array(8).fill("x"), rows: [Array(8).fill("0")] },
    { ...table, columns: Array(9).fill("x"), rows: [Array(9).fill("0")] },
  ],
  [
    { ...table, rows: Array.from({ length: 40 }, () => structuredClone(["5"])) },
    { ...table, rows: Array.from({ length: 41 }, () => structuredClone(["5"])) },
  ],
  [
    { ...chart, points: Array.from({ length: 40 }, () => structuredClone(chart.points[0])) },
    { ...chart, points: Array.from({ length: 41 }, () => structuredClone(chart.points[0])) },
  ],
  [
    { ...links, items: Array.from({ length: 20 }, () => structuredClone(links.items[0])) },
    { ...links, items: Array.from({ length: 21 }, () => structuredClone(links.items[0])) },
  ],
];
for (const [valid, oversize] of blockLimits) {
  assert.deepEqual(parseBoardReport({ blocks: [valid] }), { blocks: [valid] });
  assert.throws(() => parseBoardReport({ blocks: [oversize] }), invalid);
}
assert.equal(
  parseBoardReport({ blocks: Array.from({ length: 24 }, () => structuredClone(text)) }).blocks
    .length,
  24,
);
assert.throws(
  () => parseBoardReport({ blocks: Array.from({ length: 25 }, () => structuredClone(text)) }),
  invalid,
);
const emptyBytes = Buffer.byteLength(JSON.stringify({ blocks: [{ type: "text", text: "" }] }));
const byteLimit = "文".repeat(2700) + "a".repeat(8192 - emptyBytes - 8100);
const exact = { blocks: [{ type: "text", text: byteLimit }] };
assert.equal(Buffer.byteLength(JSON.stringify(exact)), 8192);
assert.deepEqual(parseBoardReport(exact), exact);
assert.throws(() => parseBoardReport({ blocks: [{ type: "text", text: byteLimit + "b" }] }), {
  ...invalid,
  message: "Report exceeds 8KB JSON budget",
});
const privateValue = "synthetic-private-marker";
const malformed = {
  blocks: [
    text,
    { type: "chart", points: [chart.points[0], { label: "Bad", value: privateValue }] },
  ],
};
const original = structuredClone(malformed);
assert.throws(
  () => parseBoardReport(malformed),
  (error) => {
    assert.ok(error instanceof Error);
    assert.equal(error.name, invalid.name);
    assert.match(error.message, /^Invalid report at blocks\.1\.points\.1\.value:/u);
    assert.equal(error.message.includes(privateValue), false);
    return true;
  },
);
assert.deepEqual(malformed, original);
for (const bad of [
  { ...text, action: "unused" },
  { ...table, rows: [["5", "6"]] },
  { ...links, items: [{ label: "Local", url: "file:///unused" }] },
  { type: "a2ui", source: "{}" },
  { type: "text", text: { path: "/legacy" } },
]) {
  assert.throws(() => parseBoardReport({ blocks: [bad] }), invalid);
}

const sessionKey = "agent:example:test";
const context = { grantScopeMatches: true, instanceId: "c".repeat(32) };
const prior = { sessionKey, revision: 0, widgets: [], tabs: [] };
/** @param {string} pluginKind @param {Record<string,unknown>} props */
function request(pluginKind, props) {
  return { sessionKey, name: "status", content: { kind: "plugin", pluginKind, props } };
}
const current = request("session:report", report);
assert.deepEqual(createBoardWidgetPutSnapshot(prior, current, context).widgets[0]?.props, report);
assert.equal(
  createBoardWidgetPutSnapshot(prior, request("example:a2ui", {}), context).widgets[0]?.pluginKind,
  "example:a2ui",
);
assert.equal(
  createBoardWidgetPutSnapshot(
    prior,
    { sessionKey, name: "html", content: { kind: "html", html: "<p>Ready</p>" } },
    context,
  ).revision,
  1,
);
const agent = { hot: { entry: {} } };
const memory = { get: () => agent, edit: () => agent };
/** @param {ReturnType<typeof request>} params */
function apply(params) {
  return executeSessionActorBoardCommand(memory, {
    type: "boards.putWidget",
    input: { sessionKey, params, viewGeneration: context.instanceId },
  });
}
const installed = apply(current);
assert.equal(installed.revision, 1);
const before = structuredClone(agent);
for (const rejected of [
  { ...request("canvas:a2ui", { source: "{}" }), name: "retired" },
  request("session:report", malformed),
]) {
  assert.throws(() => createBoardWidgetPutSnapshot(prior, rejected, context), invalid);
  assert.throws(() => apply(rejected), invalid);
  assert.deepEqual(agent, before);
}
assert.deepEqual(prior, { sessionKey, revision: 0, widgets: [], tabs: [] });
console.log(
  JSON.stringify({
    validVariants: report.blocks.length,
    nestedLimits: blockLimits.length,
    boardRevision: installed.revision,
  }),
);
