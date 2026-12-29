import {
  createRequestCaptureJsonFetch,
  installPinnedHostnameTestHooks,
} from "openclaw/plugin-sdk/test-media-understanding";
import { describe, expect, it } from "vitest";
import { extractOcr, OCR_RESPONSE } from "./mistral-ocr.test-support.js";

installPinnedHostnameTestHooks();

describe("Mistral OCR page and table word scores", () => {
  it.each([{ words: null }, { words: [] }])(
    "preserves page word list semantics for $words",
    async ({ words }) => {
      const { fetchFn } = createRequestCaptureJsonFetch({
        ...OCR_RESPONSE,
        pages: [
          {
            index: 1,
            markdown: "[tbl-0.md](tbl-0.md)",
            images: [],
            dimensions: null,
            confidence_scores: {
              word_confidence_scores: words,
              average_page_confidence_score: 0,
              minimum_page_confidence_score: 0,
            },
            tables: [
              {
                id: "tbl-0.md",
                content: "| Item | Units |\n| --- | --- |\n| A | 4 |",
                format: "markdown",
                word_confidence_scores: null,
              },
            ],
          },
        ],
      });
      const { pages } = await extractOcr(fetchFn, { pageNumbers: [2], documentPageCount: 2 });
      expect(pages).toHaveLength(1);
      expect(pages[0]?.index).toBe(1);
      expect(pages[0]?.confidenceScores).toStrictEqual({
        averagePageConfidenceScore: 0,
        minimumPageConfidenceScore: 0,
        ...(words === null ? {} : { wordConfidenceScores: [] }),
      });
      expect(pages[0]?.tables?.[0]?.wordConfidenceScores).toBeNull();
    },
  );
});
