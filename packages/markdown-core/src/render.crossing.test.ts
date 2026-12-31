import { expect, it } from "vitest";
import { markdownToIR } from "./ir.js";
import { htmlLink, identity, link, marker, plainIR, style } from "./markdown.test-support.js";
import { renderMarkdownWithMarkers } from "./render.js";

it("reuses opened markers when a link and a spoiler outlive successive ancestors", () => {
  const ir = plainIR("abcdef", [style(0, 3, "bold"), style(2, 6, "spoiler")], [link(1, 5)]);
  const opens: string[] = [];
  const rendered = renderMarkdownWithMarkers(ir, {
    styleMarkers: {
      bold: marker("b"),
      spoiler: {
        open: () => {
          opens.push("spoiler");
          return "<s>";
        },
        close: "</s>",
      },
    },
    escapeText: identity,
    buildLink: (span) => {
      opens.push(span.href);
      return htmlLink(span);
    },
  });

  expect(rendered).toBe(
    '<b>a<a href="https://example.com">b<s>c</s></a></b><a href="https://example.com"><s>de</s></a><s>f</s>',
  );
  expect(opens).toEqual(["https://example.com", "spoiler"]);
});

it("emits a collapsed link once before the next style opens at the same offset", () => {
  const ir = plainIR("abcd", [style(0, 3, "bold"), style(2, 4, "italic")], [link(0, 2)]);
  const rendered = renderMarkdownWithMarkers(ir, {
    styleMarkers: { bold: marker("b"), italic: marker("i") },
    escapeText: identity,
    buildLink: ({ end }) => ({ start: end, end, open: " [", close: "1]" }),
  });

  expect(rendered).toBe("<b>ab [1]<i>c</i></b><i>d</i>");
});

it("keeps escaped code whitespace inside emphasis when a link renderer declines the label", () => {
  const declined: string[] = [];
  const ir = markdownToIR("**[`a&b `](https://example.org)** next");
  const rendered = renderMarkdownWithMarkers(ir, {
    styleMarkers: { bold: marker("b"), code: marker("code") },
    escapeText: (text) => text.replaceAll("&", "&amp;"),
    buildLink: (span, text) => {
      declined.push(text.slice(span.start, span.end));
      return null;
    },
  });

  expect(declined).toEqual(["a&b "]);
  expect(rendered).toBe("<b><code>a&amp;b </code></b> next");
});
