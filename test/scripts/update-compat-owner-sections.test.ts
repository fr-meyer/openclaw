import { afterAll, describe, expect, it } from "vitest";
import { createNativeTypeScriptParser } from "../../scripts/lib/native-typescript.mts";
import {
  collectEmittedOwnerSections,
  emittedOwnerAt,
} from "../../scripts/lib/update-compat-owner-sections.mts";

const parser = createNativeTypeScriptParser();
afterAll(() => parser.close());

function inspect(source: string) {
  const sourceFile = parser.parseSourceFile("emitted-owner-fixture.mjs", source);
  const sections = collectEmittedOwnerSections(sourceFile);
  return { sections, owner: (text: string) => emittedOwnerAt(sections, source.indexOf(text)) };
}

describe("emitted compatibility owner sections", () => {
  it.each(["//#region ", "// "])("recognizes exact top-level %s module boundaries", (prefix) => {
    const source = `${prefix}src/daemon/first.ts
export const first = 1;
${prefix}src/daemon/second.ts
export const second = 2;
`;
    const { sections, owner } = inspect(source);
    expect(sections.map((section) => section.module)).toEqual([
      "src/daemon/first.ts",
      "src/daemon/second.ts",
    ]);
    expect(owner("export const first")).toBe("src/daemon/first.ts");
    expect(owner("export const second")).toBe("src/daemon/second.ts");
  });

  it("ends legacy sections without restoring an outer owner, including EOF-only boundaries", () => {
    const source = `//#region src/outer.ts
const outer = 1;
//#region src/inner.ts
const inner = 2;
//#endregion
const unowned = 3;
//#endregion
`;
    const { sections, owner } = inspect(source);
    expect(owner("const outer")).toBe("src/outer.ts");
    expect(owner("const inner")).toBe("src/inner.ts");
    expect(owner("const unowned")).toBeUndefined();
    expect(sections.map((section) => section.module)).toEqual([
      "src/outer.ts",
      "src/inner.ts",
      undefined,
      undefined,
    ]);
    expect(emittedOwnerAt(sections, source.length)).toBeUndefined();
  });

  it.each([
    "// node:fs",
    "// virtual:generated",
    "// \u0000virtual-module",
    "// /absolute/module.ts",
    "// C:/absolute/module.ts",
    "// https://example.invalid/module.ts",
    "// ../src/daemon/inspect.ts",
    "// src/./daemon/inspect.ts",
    "// src/daemon/../inspect.ts",
    "// src//daemon/inspect.ts",
    "// src\\daemon\\inspect.ts",
    "// src/daemon/inspect.ts ",
    "// ",
    "//#region ../src/daemon/inspect.ts",
    "//#region",
    "//#endregion",
  ])("clears ownership at the explicit invalid/unowned boundary %j", (boundary) => {
    const { owner } = inspect(`// src/daemon/inspect.ts
const before = 1;
${boundary}
const after = 2;
`);
    expect(owner("const before")).toBe("src/daemon/inspect.ts");
    expect(owner("const after")).toBeUndefined();
  });

  it("retains other canonical module identities literally instead of extracting a mentioned src path", () => {
    for (const module of [
      "node_modules/pkg/index.js",
      "other/inspect.ts",
      "note about src/daemon/inspect.ts",
    ]) {
      const { owner } = inspect(`// src/daemon/inspect.ts
const before = 1;
// ${module}
const after = 2;
`);
      expect(owner("const after")).toBe(module);
      expect(owner("const after")).not.toBe("src/daemon/inspect.ts");
    }
  });

  it("does not impose an ASCII, extension, source-existence, or new root allowlist", () => {
    for (const module of [
      "src/한글/naïve name.ts",
      "internal/without-extension",
      "root-module.ts",
    ]) {
      expect(inspect(`// ${module}\nexport const value = 1;`).owner("export const value")).toBe(
        module,
      );
    }
  });

  it("ignores fake headers in templates, strings, block comments, and nested bodies", () => {
    const source =
      "const template = `\n// src/fake-template.ts\n//#region src/fake-region.ts\n`;\n" +
      'const string = "// src/fake-string.ts";\n' +
      "/*\n// src/fake-block.ts\n//#region src/fake-block-region.ts\n*/\n" +
      "function nested() {\n// src/fake-nested.ts\n//#region src/fake-nested-region.ts\nreturn 1;\n}\n" +
      "export const unowned = 1;\n";
    const { sections, owner } = inspect(source);
    expect(sections).toEqual([]);
    expect(owner("export const unowned")).toBeUndefined();
  });

  it("does not let fake nested/template boundaries overwrite a genuine owner", () => {
    const source =
      "// src/daemon/inspect.ts\nconst template = `\n// src/fake.ts\n`;\n" +
      "function nested() {\n//#endregion\n// src/fake.ts\nreturn 1;\n}\n" +
      "export const stillOwned = 1;\n";
    const { sections, owner } = inspect(source);
    expect(sections.map((section) => section.module)).toEqual(["src/daemon/inspect.ts"]);
    expect(owner("export const stillOwned")).toBe("src/daemon/inspect.ts");
  });

  it("rejects inline or indented comments as producer boundaries", () => {
    const { sections } = inspect(
      "const first = 1; // src/inline.ts\n  // src/indented.ts\nexport const value = 2;\n",
    );
    expect(sections).toEqual([]);
  });

  // Corrected from R2: overlapping simple comments explicitly withdraw emitted ownership.
  it.each([
    "// Copyright 2026 Example, @license MIT",
    "// Retained copyright prose @preserve this notice",
    "// Retained annotation prose @__PURE__",
    "// Retained annotation prose @__NO_SIDE_EFFECTS__",
    "// Retained annotation prose @vite-ignore",
    "// @vite-ignore",
    "// Copyright @licenseMIT",
  ])(
    "becomes unowned at overlapping simple comment %j and recovers only at a new header",
    (comment) => {
      const { sections, owner } = inspect(
        `// src/daemon/inspect.ts\nconst before = 1;\n${comment}\nexport const after = 2;\n// src/daemon/recovered.ts\nexport const recovered = 3;\n`,
      );
      expect(owner("const before")).toBe("src/daemon/inspect.ts");
      expect(owner("export const after")).toBeUndefined();
      expect(owner("export const recovered")).toBe("src/daemon/recovered.ts");
      expect(sections.map((section) => section.module)).toEqual([
        "src/daemon/inspect.ts",
        undefined,
        "src/daemon/recovered.ts",
      ]);
    },
  );

  it.each([
    ["//#region ", "src/@license/inspect.ts"],
    ["// ", "src/@license/inspect.ts"],
    ["//#region ", "src/@preserve/inspect.ts"],
    ["// ", "src/@preserve/inspect.ts"],
    ["//#region ", "root@vite-ignore.mjs"],
    ["// ", "root@vite-ignore.mjs"],
  ])(
    "preserves explicit legacy identity but rejects overlapping simple identity for %s%s",
    (prefix, module) => {
      const { owner } = inspect(
        `// src/previous.ts\nconst before = 0;\n${prefix}${module}\nexport const value = 1;\n// src/recovered.ts\nexport const recovered = 2;\n`,
      );
      expect(owner("const before")).toBe("src/previous.ts");
      expect(owner("export const value")).toBe(prefix === "// " ? undefined : module);
      expect(owner("export const recovered")).toBe("src/recovered.ts");
    },
  );

  it("supports BOM/CRLF and non-boundary legal/annotation forms without resetting a real owner", () => {
    const source =
      "\ufeff// src/daemon/inspect.ts\r\n/*! @license fixture */\r\nexport const first = 1;\r\n" +
      "//! @license fixture\r\n//! @preserve fixture\r\n//! fixture\r\n/* @__PURE__ */\r\n/* @__NO_SIDE_EFFECTS__ */\r\n/* @vite-ignore */\r\n" +
      "export const second = 2;\r\n";
    const { sections, owner } = inspect(source);
    expect(sections.map((section) => section.module)).toEqual(["src/daemon/inspect.ts"]);
    expect(owner("export const first")).toBe("src/daemon/inspect.ts");
    expect(owner("export const second")).toBe("src/daemon/inspect.ts");
  });

  it("makes a BOM/CRLF ambiguous simple marker unowned before a declaration, then recovers", () => {
    const { owner } = inspect(
      "\ufeff// src/previous.ts\r\nconst before = 1;\r\n" +
        "// Copyright @license MIT\r\nexport const unowned = 2;\r\n" +
        "// src/recovered.ts\r\nexport const recovered = 3;\r\n",
    );
    expect(owner("const before")).toBe("src/previous.ts");
    expect(owner("export const unowned")).toBeUndefined();
    expect(owner("export const recovered")).toBe("src/recovered.ts");
  });

  it("uses real returned SourceFiles after native parser batch replacement", () => {
    const source = "// src/daemon/inspect.ts\nexport const retained = 1;\n";
    const sourceFile = parser.parseSourceFile("retained-owner.mjs", source);
    parser.parseSourceFile("replacement-owner.mjs", "export const replacement = 2;");
    expect(
      emittedOwnerAt(
        collectEmittedOwnerSections(sourceFile),
        source.indexOf("export const retained"),
      ),
    ).toBe("src/daemon/inspect.ts");
  });
});
