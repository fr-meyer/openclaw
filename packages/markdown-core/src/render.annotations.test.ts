import { expect, it } from "vitest";
import { markdownToIR, sliceMarkdownIR } from "./ir.js";
import { attributed, htmlLink, identity, marker } from "./markdown.test-support.js";
import { renderMarkdownWithAttributedRanges } from "./render-attributed.js";
import { renderMarkdownWithMarkers } from "./render.js";

const transcript = (source: string) =>
  markdownToIR(source, { assistantTranscriptRoleHeaders: true });

const annotationMarkers = {
  assistant_transcript_role: { ...marker("code"), suppressNestedFormatting: true },
};

it("clips a linked bold label to the prose outside a transcript header", () => {
  const ir = transcript("[**user[t] ping**](https://example.org)");
  const labels: string[] = [];
  const rendered = renderMarkdownWithMarkers(ir, {
    annotationMarkers,
    styleMarkers: { bold: marker("b") },
    escapeText: identity,
    buildLink: (link, text) => {
      labels.push(text.slice(link.start, link.end));
      return htmlLink(link);
    },
  });

  expect(labels).toEqual([" ping"]);
  expect(rendered).toBe('<code>user[t]</code><a href="https://example.org"><b> ping</b></a>');
});

it("reopens emphasis between and after two role headers in a sliced transcript", () => {
  const ir = transcript("**user[t] a\nassistant[q] b**");
  const slice = sliceMarkdownIR(ir, 4, ir.text.length);
  expect(
    renderMarkdownWithMarkers(slice, {
      annotationMarkers,
      styleMarkers: { bold: marker("b") },
      escapeText: identity,
    }),
  ).toBe("<code>[t]</code><b> a\n</b><code>assistant[q]</code><b> b</b>");
});

it("keeps quote prefixes and both link suffixes outside shifted UTF-16 ranges", () => {
  const ir = transcript(
    "> user[t] **[A](https://example.org)😀[B](https://example.org) tail**\n> assistant[q] 文",
  );
  const rendered = renderMarkdownWithAttributedRanges(ir, {
    styleMap: { bold: "strong" },
    annotationStyleMap: { assistant_transcript_role: "role" },
    blockquotePrefix: "» ",
    renderLink: () => "(🔗)",
  });

  expect(rendered).toEqual(
    attributed("» user[t] A(🔗)😀B(🔗) tail\n» assistant[q] 文", [
      [2, 7, "role"],
      [10, 1, "strong"],
      [15, 3, "strong"],
      [22, 5, "strong"],
      [30, 12, "role"],
    ]),
  );
});
