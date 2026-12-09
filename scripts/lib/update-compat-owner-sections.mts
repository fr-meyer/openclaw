import * as ts from "typescript/unstable/ast";

export type EmittedOwnerSection = { start: number; module: string | undefined };

function canonicalModuleId(value: string): string | undefined {
  if (
    !value ||
    value.trim() !== value ||
    /\p{Cc}/u.test(value) ||
    value.startsWith("/") ||
    value.includes("\\") ||
    /^[A-Za-z][A-Za-z0-9+.-]*:/.test(value) ||
    value.split("/").some((part) => ["", ".", ".."].includes(part))
  ) {
    return undefined;
  }
  return value;
}

/** Producer module boundaries are real top-level leading line comments, never source substrings. */
export function collectEmittedOwnerSections(sourceFile: ts.SourceFile): EmittedOwnerSection[] {
  const sections: EmittedOwnerSection[] = [];
  const seen = new Set<number>();
  const source = sourceFile.text;
  for (const node of [...sourceFile.statements, sourceFile.endOfFileToken]) {
    for (const range of ts.getLeadingCommentRanges(source, node.getFullStart()) ?? []) {
      if (seen.has(range.pos) || range.kind !== ts.SyntaxKind.SingleLineCommentTrivia) {
        continue;
      }
      seen.add(range.pos);
      // Rolldown emits at column zero. A file-leading BOM is not part of the module id.
      if (
        range.pos !== 0 &&
        source[range.pos - 1] !== "\n" &&
        !(range.pos === 1 && source.startsWith("\ufeff"))
      ) {
        continue;
      }
      const comment = source.slice(range.pos, range.end).replace(/\r$/, "");
      // This preserved form is outside the simple "// <payload>" boundary grammar.
      if (comment.startsWith("//!")) {
        continue;
      }
      let module: string | undefined;
      if (/^\/\/#endregion(?:[ \t]|$)/.test(comment)) {
        // Ending a section never restores an outer owner.
      } else if (/^\/\/#region(?:[ \t]|$)/.test(comment)) {
        module = comment.startsWith("//#region ")
          ? canonicalModuleId(comment.slice("//#region ".length))
          : undefined;
      } else if (comment.startsWith("// ")) {
        const payload = comment.slice(3);
        // The pinned producer preserves comments containing these tokens anywhere.
        // Identical bytes could also be a module id: neither grant it nor inherit an owner.
        module = /@license|@preserve|@__PURE__|@__NO_SIDE_EFFECTS__|@vite-ignore/.test(payload)
          ? undefined
          : canonicalModuleId(payload);
      } else {
        continue;
      }
      // Invalid/virtual/external and ambiguous simple boundaries explicitly become unowned.
      sections.push({ start: range.pos, module });
    }
  }
  return sections.toSorted((left, right) => left.start - right.start);
}

export function emittedOwnerAt(
  sections: readonly EmittedOwnerSection[],
  offset: number,
): string | undefined {
  let low = 0;
  let high = sections.length;
  while (low < high) {
    const middle = Math.floor((low + high) / 2);
    if (sections[middle]!.start <= offset) {
      low = middle + 1;
    } else {
      high = middle;
    }
  }
  return sections[low - 1]?.module;
}
