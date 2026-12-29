import assert from "node:assert/strict";
import test from "node:test";
import { defaultTreeAdapter, parse } from "parse5";
import "../scripts/tsx.mjs";

const { readWidgetInputPreview } = await import("../src/shared/widget-input-preview.ts");
const { parseWidgetInputDocument, buildWidgetInputShell } =
  await import("../ui/src/lib/widget-input-document.ts");

/** @param {import("../ui/src/lib/widget-input-document.ts").WidgetInputNode | undefined} node */
function previewElement(node) {
  assert.ok(node && typeof node !== "string");
  return node;
}

/**
 * @param {import("parse5").DefaultTreeAdapterTypes.Element} element
 * @param {string} key
 */
function attr(element, key) {
  return element.attrs.find(({ name }) => name === key)?.value;
}

test("projects only a title and bounded live HTML from the Gateway event", () => {
  const title = "T".repeat(256);
  const html = "文".repeat(128 * 1024);
  assert.deepEqual(
    readWidgetInputPreview({ title, html, tools: ["unused"], netOrigins: ["unused"] }),
    { title, html },
  );
  for (const input of [
    { title: title + "x", html: "ok" },
    { title, html: html + "x" },
    { title, html: "" },
    { title: 1, html: "ok" },
    { title, html: { text: "ok" } },
    { title, pluginKind: "canvas:a2ui", source: "legacy" },
    null,
  ]) {
    assert.equal(readWidgetInputPreview(input), undefined);
  }
});

test("keeps HTML text and accessible SVG data across the live preview boundary", () => {
  const preview = readWidgetInputPreview({
    title: "Sales",
    html: '<p>A &amp; B</p><svg viewBox="0 0 8 8" aria-label="Sales"><text x="1">5</text></svg>',
  });
  assert.ok(preview);
  const svg = "http://www.w3.org/2000/svg";
  assert.deepEqual(parseWidgetInputDocument(preview.html), [
    { tag: "p", namespace: "http://www.w3.org/1999/xhtml", attributes: [], children: ["A & B"] },
    {
      tag: "svg",
      namespace: svg,
      attributes: [
        ["viewBox", "0 0 8 8"],
        ["aria-label", "Sales"],
      ],
      children: [{ tag: "text", namespace: svg, attributes: [["x", "1"]], children: ["5"] }],
    },
  ]);
});

test("drops unsupported content without reinterpreting descendants as visible markup", () => {
  const [before, after, ...rest] = parseWidgetInputDocument(
    "<p>before</p><template><p>hidden</p></template><object>fallback</object>" +
      "<script>ignored</script><iframe>ignored</iframe><p>after</p>",
  );
  assert.deepEqual(previewElement(before).children, ["before"]);
  assert.deepEqual(previewElement(after).children, ["after"]);
  assert.deepEqual(rest, []);
});

test("keeps display attributes and drops navigation, action and resource references", () => {
  const [link, svg] = parseWidgetInputDocument(
    '<a href="#local" title="Visible" onclick="unused" data-tool="unused">Label</a>' +
      '<svg><use x="2" xlink:href="#item" href="#item"/></svg>',
  );
  assert.deepEqual(previewElement(link).attributes, [["title", "Visible"]]);
  assert.deepEqual(previewElement(link).children, ["Label"]);
  assert.deepEqual(previewElement(previewElement(svg).children[0]).attributes, [["x", "2"]]);
});

test("shares one 4096-node budget across sibling subtrees and resets it per snapshot", () => {
  const nodes = parseWidgetInputDocument("<div>" + "<br>".repeat(4093) + "</div><p>end</p><hr>");
  assert.equal(nodes.length, 2);
  assert.equal(previewElement(nodes[0]).children.length, 4093);
  assert.deepEqual(previewElement(nodes[1]).children, ["end"]);
  assert.equal(previewElement(parseWidgetInputDocument("<hr>")[0]).tag, "hr");
});

test("stops deep output at level 128 while preserving a later sibling", () => {
  const [first, last] = parseWidgetInputDocument(
    "<div>".repeat(129) + "<p>deep</p>" + "</div>".repeat(129) + "<p>end</p>",
  );
  let current = previewElement(first);
  for (let depth = 0; depth < 128; depth++) {
    assert.equal(current.tag, "div");
    assert.equal(current.children.length, 1);
    current = previewElement(current.children[0]);
  }
  assert.equal(current.tag, "div");
  assert.deepEqual(current.children, []);
  assert.deepEqual(previewElement(last).children, ["end"]);
});

test("restricts the preview shell to the nonce-bound runtime and inert document policy", () => {
  const runtime = '/assets/preview.js?theme="bright"&v=2';
  const document = parse(buildWidgetInputShell("preview-123", runtime));
  const root = document.childNodes.find((node) => node.nodeName === "html");
  assert.ok(root && defaultTreeAdapter.isElementNode(root));
  const head = root.childNodes.find((node) => node.nodeName === "head");
  const body = root.childNodes.find((node) => node.nodeName === "body");
  assert.ok(head && defaultTreeAdapter.isElementNode(head));
  assert.ok(body && defaultTreeAdapter.isElementNode(body));
  const policy = head.childNodes.find(
    (node) =>
      defaultTreeAdapter.isElementNode(node) &&
      node.tagName === "meta" &&
      attr(node, "http-equiv") === "Content-Security-Policy",
  );
  assert.ok(policy && defaultTreeAdapter.isElementNode(policy));
  const content = attr(policy, "content");
  assert.ok(content);
  const directives = content
    .split(";")
    .map((value) => value.trim())
    .filter(Boolean);
  assert.deepEqual(directives.toSorted(), [
    "base-uri 'none'",
    "default-src 'none'",
    "form-action 'none'",
    "script-src 'nonce-preview-123'",
    "style-src 'unsafe-inline'",
  ]);
  assert.equal(body.childNodes.length, 1);
  const [script] = body.childNodes;
  assert.ok(script && defaultTreeAdapter.isElementNode(script));
  assert.equal(script.nodeName, "script");
  assert.equal(attr(script, "src"), runtime);
  assert.equal(attr(script, "nonce"), "preview-123");
  assert.deepEqual(script.childNodes, []);
});
