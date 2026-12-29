// Mistral OCR response contracts exercised through the provider boundary.
import {
  createRequestCaptureJsonFetch,
  installPinnedHostnameTestHooks,
} from "openclaw/plugin-sdk/test-media-understanding";
import { describe, expect, it } from "vitest";
import { mistralMediaUnderstandingProvider } from "./media-understanding-provider.js";
import {
  extractOcr,
  OCR_PAGE,
  OCR_RESPONSE,
  PNG_BASE64,
  requestBodyText,
  withFrozenClock,
} from "./mistral-ocr.test-support.js";

installPinnedHostnameTestHooks();

describe("mistralMediaUnderstandingProvider", () => {
  it("sends PDFs to the OCR endpoint and preserves markdown plus block metadata", async () => {
    const { fetchFn, getRequest } = createRequestCaptureJsonFetch({
      pages: [
        {
          index: 1,
          markdown: "[tbl-1.md](tbl-1.md)",
          header: "Quarterly report",
          footer: "Confidential",
          images: [
            {
              id: "img-1",
              top_left_x: 4,
              top_left_y: 5,
              bottom_right_x: 40,
              bottom_right_y: 50,
              image_annotation: '{"kind":"chart"}',
            },
          ],
          hyperlinks: ["https://example.invalid/report"],
          dimensions: { dpi: 200, height: 100, width: 100 },
          confidence_scores: {
            average_page_confidence_score: 0.97,
            minimum_page_confidence_score: 0.81,
          },
          tables: [{ id: "tbl-1", content: "| A | B |", format: "markdown" }],
          blocks: [
            {
              type: "table",
              content: "| A | B |",
              table_id: "tbl-1",
              top_left_x: 1,
              top_left_y: 2,
              bottom_right_x: 10,
              bottom_right_y: 20,
              confidence_scores: {
                average_content_confidence_score: 0.94,
                minimum_content_confidence_score: null,
                block_type_confidence_score: 0.99,
              },
            },
          ],
        },
      ],
      model: "mistral-ocr-4-1",
      document_annotation: '{"report":"quarterly"}',
      usage_info: { pages_processed: 1, doc_size_bytes: 1234 },
    });

    const result = await mistralMediaUnderstandingProvider.extractDocumentText!({
      buffer: Buffer.from("pdf-bytes"),
      fileName: "table.pdf",
      mime: "application/pdf",
      apiKey: "test-mistral-key",
      model: "mistral-ocr-4-1",
      pageNumbers: [2],
      timeoutMs: 5000,
      fetchFn,
    });

    expect(getRequest().url).toBe("https://api.mistral.ai/v1/ocr");
    const body = JSON.parse(requestBodyText(getRequest().init?.body)) as Record<string, unknown>;
    expect(body).toMatchObject({
      model: "mistral-ocr-4-1",
      include_image_base64: true,
      include_blocks: true,
      confidence_scores_granularity: "block",
      table_format: "markdown",
      extract_header: true,
      extract_footer: true,
      pages: [1],
      document: {
        type: "document_url",
        document_url: `data:application/pdf;base64,${Buffer.from("pdf-bytes").toString("base64")}`,
        document_name: "table.pdf",
      },
    });
    expect(result).toMatchObject({
      model: "mistral-ocr-4-1",
      documentAnnotation: '{"report":"quarterly"}',
      text: expect.stringContaining("| A | B |"),
      usage: { pagesProcessed: 1, documentSizeBytes: 1234 },
      pages: [
        {
          index: 1,
          header: "Quarterly report",
          footer: "Confidential",
          images: [
            {
              id: "img-1",
              topLeftX: 4,
              topLeftY: 5,
              bottomRightX: 40,
              bottomRightY: 50,
              imageAnnotation: '{"kind":"chart"}',
            },
          ],
          hyperlinks: ["https://example.invalid/report"],
          dimensions: { dpi: 200, height: 100, width: 100 },
          confidenceScores: {
            averagePageConfidenceScore: 0.97,
            minimumPageConfidenceScore: 0.81,
          },
          tables: [{ id: "tbl-1", content: "| A | B |", format: "markdown" }],
          blocks: [
            {
              type: "table",
              content: "| A | B |",
              tableId: "tbl-1",
              topLeftX: 1,
              confidenceScores: {
                averageContentConfidenceScore: 0.94,
                minimumContentConfidenceScore: null,
                blockTypeConfidenceScore: 0.99,
              },
            },
          ],
        },
      ],
    });
  });

  it("preserves word confidence arrays and nullable OCR metadata", async () => {
    const { fetchFn, getRequest } = createRequestCaptureJsonFetch({
      pages: [
        {
          index: 0,
          markdown: "Hello",
          header: null,
          footer: null,
          images: [
            {
              id: "img-null",
              top_left_x: null,
              top_left_y: null,
              bottom_right_x: null,
              bottom_right_y: null,
              image_annotation: null,
            },
          ],
          tables: [
            {
              id: "tbl-words",
              content: "| Hello |",
              format: "markdown",
              word_confidence_scores: [{ text: "Hello", confidence: 0.96, start_index: 2 }],
            },
          ],
          dimensions: null,
          confidence_scores: {
            average_page_confidence_score: 0.96,
            minimum_page_confidence_score: 0.96,
            word_confidence_scores: [{ text: "Hello", confidence: 0.96, start_index: 0 }],
          },
          blocks: null,
        },
      ],
      model: "mistral-ocr-4-1",
      usage_info: { pages_processed: 1, doc_size_bytes: null },
    });

    const result = await mistralMediaUnderstandingProvider.extractDocumentText!({
      buffer: Buffer.from("pdf"),
      fileName: "words.pdf",
      mime: "application/pdf",
      pageNumbers: [1],
      apiKey: "test-mistral-key",
      confidenceScoresGranularity: "word",
      timeoutMs: 5000,
      fetchFn,
    });

    expect(JSON.parse(requestBodyText(getRequest().init?.body))).toMatchObject({
      confidence_scores_granularity: "word",
    });
    expect(result.pages[0]).toEqual({
      index: 0,
      markdown: "Hello",
      header: null,
      footer: null,
      images: [
        {
          id: "img-null",
          topLeftX: null,
          topLeftY: null,
          bottomRightX: null,
          bottomRightY: null,
          imageAnnotation: null,
        },
      ],
      tables: [
        {
          id: "tbl-words",
          content: "| Hello |",
          format: "markdown",
          wordConfidenceScores: [{ text: "Hello", confidence: 0.96, startIndex: 2 }],
        },
      ],
      dimensions: null,
      confidenceScores: {
        averagePageConfidenceScore: 0.96,
        minimumPageConfidenceScore: 0.96,
        wordConfidenceScores: [{ text: "Hello", confidence: 0.96, startIndex: 0 }],
      },
      blocks: null,
    });
  });

  it("rejects malformed OCR responses", async () => {
    const { fetchFn } = createRequestCaptureJsonFetch({ pages: [{ index: 0 }] });

    await expect(
      mistralMediaUnderstandingProvider.extractDocumentText!({
        buffer: Buffer.from("pdf"),
        fileName: "doc.pdf",
        mime: "application/pdf",
        pageNumbers: [1],
        apiKey: "***",
        timeoutMs: 5000,
        fetchFn,
      }),
    ).rejects.toThrow("invalid page at position 0");
  });

  it("rejects malformed page confidence metadata", async () => {
    const { fetchFn } = createRequestCaptureJsonFetch({
      pages: [
        {
          index: 0,
          markdown: "Hello",
          images: [],
          dimensions: null,
          confidence_scores: { average_page_confidence_score: 0.9 },
        },
      ],
      model: "mistral-ocr-4-1",
      usage_info: { pages_processed: 1, doc_size_bytes: 3 },
    });

    await expect(
      mistralMediaUnderstandingProvider.extractDocumentText!({
        buffer: Buffer.from("pdf"),
        fileName: "doc.pdf",
        mime: "application/pdf",
        pageNumbers: [1],
        apiKey: "test-mistral-key",
        timeoutMs: 5000,
        fetchFn,
      }),
    ).rejects.toThrow("invalid page at position 0");
  });

  it("rejects confidence scores outside the documented range", async () => {
    const { fetchFn } = createRequestCaptureJsonFetch({
      pages: [
        {
          index: 0,
          markdown: "Hello",
          images: [],
          dimensions: null,
          confidence_scores: {
            average_page_confidence_score: 1.01,
            minimum_page_confidence_score: 0.9,
          },
        },
      ],
      model: "mistral-ocr-4-1",
      usage_info: { pages_processed: 1, doc_size_bytes: 3 },
    });

    await expect(
      mistralMediaUnderstandingProvider.extractDocumentText!({
        buffer: Buffer.from("pdf"),
        fileName: "doc.pdf",
        mime: "application/pdf",
        pageNumbers: [1],
        apiKey: "test-mistral-key",
        timeoutMs: 5000,
        fetchFn,
      }),
    ).rejects.toThrow("invalid page at position 0");
  });

  it("rejects OCR responses that omit model provenance", async () => {
    const { fetchFn } = createRequestCaptureJsonFetch({
      pages: [{ index: 0, markdown: "Hello", images: [], dimensions: null }],
      usage_info: { pages_processed: 1, doc_size_bytes: 3 },
    });

    await expect(
      mistralMediaUnderstandingProvider.extractDocumentText!({
        buffer: Buffer.from("pdf"),
        fileName: "doc.pdf",
        mime: "application/pdf",
        pageNumbers: [1],
        apiKey: "test-mistral-key",
        timeoutMs: 5000,
        fetchFn,
      }),
    ).rejects.toThrow("response missing model");
  });

  it("rejects malformed document annotation metadata", async () => {
    const { fetchFn } = createRequestCaptureJsonFetch({
      pages: [{ index: 0, markdown: "Hello", images: [], dimensions: null }],
      model: "mistral-ocr-4-1",
      document_annotation: { invalid: true },
      usage_info: { pages_processed: 1, doc_size_bytes: 3 },
    });

    await expect(
      mistralMediaUnderstandingProvider.extractDocumentText!({
        buffer: Buffer.from("pdf"),
        fileName: "doc.pdf",
        mime: "application/pdf",
        pageNumbers: [1],
        apiKey: "test-mistral-key",
        timeoutMs: 5000,
        fetchFn,
      }),
    ).rejects.toThrow("invalid document annotation");
  });

  it("rejects empty OCR page output", async () => {
    const { fetchFn } = createRequestCaptureJsonFetch({
      pages: [],
      model: "mistral-ocr-4-1",
      usage_info: { pages_processed: 0, doc_size_bytes: 3 },
    });

    await expect(
      mistralMediaUnderstandingProvider.extractDocumentText!({
        buffer: Buffer.from("pdf"),
        fileName: "doc.pdf",
        mime: "application/pdf",
        pageNumbers: [1],
        apiKey: "test-mistral-key",
        timeoutMs: 5000,
        fetchFn,
      }),
    ).rejects.toThrow("response contained no page text");
  });

  it("rejects a page with no textual content", async () => {
    const { fetchFn } = createRequestCaptureJsonFetch({
      pages: [{ index: 0, markdown: "  ", images: [], dimensions: null }],
      model: "mistral-ocr-4-1",
      usage_info: { pages_processed: 1, doc_size_bytes: 3 },
    });

    await expect(
      mistralMediaUnderstandingProvider.extractDocumentText!({
        buffer: Buffer.from("pdf"),
        fileName: "doc.pdf",
        mime: "application/pdf",
        pageNumbers: [1],
        apiKey: "test-mistral-key",
        timeoutMs: 5000,
        fetchFn,
      }),
    ).rejects.toThrow("returned no page text at position 0");
  });

  it("preserves an image-only page for downstream vision with its original page index", async () => {
    const { fetchFn } = createRequestCaptureJsonFetch({
      ...OCR_RESPONSE,
      pages: [
        {
          ...OCR_PAGE,
          index: 1,
          markdown: "",
          images: [
            {
              id: "diagram",
              top_left_x: null,
              top_left_y: null,
              bottom_right_x: null,
              bottom_right_y: null,
              image_base64: `data:image/png;base64,${PNG_BASE64}`,
            },
          ],
        },
      ],
    });

    const result = await extractOcr(fetchFn, { pageNumbers: [2], documentPageCount: 2 });

    expect(result.text).toBe("<!-- page:2 -->");
    expect(result.pages[0]).toMatchObject({
      index: 1,
      markdown: "",
      images: [{ id: "diagram", imageBase64: PNG_BASE64, imageMimeType: "image/png" }],
    });
  });

  it("rejects duplicate OCR page indexes", async () => {
    const { fetchFn } = createRequestCaptureJsonFetch({
      pages: [
        { index: 0, markdown: "First", images: [], dimensions: null },
        { index: 0, markdown: "Duplicate", images: [], dimensions: null },
      ],
      model: "mistral-ocr-4-1",
      usage_info: { pages_processed: 2, doc_size_bytes: 3 },
    });

    await expect(
      mistralMediaUnderstandingProvider.extractDocumentText!({
        buffer: Buffer.from("pdf"),
        fileName: "doc.pdf",
        mime: "application/pdf",
        apiKey: "test-mistral-key",
        pageNumbers: [1],
        timeoutMs: 5000,
        fetchFn,
      }),
    ).rejects.toThrow("duplicate page index 0");
  });

  it("rejects malformed OCR blocks", async () => {
    const { fetchFn } = createRequestCaptureJsonFetch({
      pages: [
        {
          index: 0,
          markdown: "Hello",
          images: [],
          dimensions: null,
          blocks: [{ content: "missing type" }],
        },
      ],
      model: "mistral-ocr-4-1",
      usage_info: { pages_processed: 1, doc_size_bytes: 3 },
    });

    await expect(
      mistralMediaUnderstandingProvider.extractDocumentText!({
        buffer: Buffer.from("pdf"),
        fileName: "doc.pdf",
        mime: "application/pdf",
        pageNumbers: [1],
        apiKey: "test-mistral-key",
        timeoutMs: 5000,
        fetchFn,
      }),
    ).rejects.toThrow("invalid block at page position 0, block 0");
  });

  it("preserves unknown OCR block discriminators and recognized metadata", async () => {
    const { fetchFn } = createRequestCaptureJsonFetch({
      pages: [
        {
          index: 0,
          markdown: "Hello",
          images: [],
          dimensions: null,
          blocks: [
            {
              type: "future_layout_block",
              content: "Future content",
              table_id: "future-table",
              image_id: "future-image",
              top_left_x: 1,
              top_left_y: 2,
              bottom_right_x: 10,
              bottom_right_y: 20,
            },
          ],
        },
      ],
      model: "mistral-ocr-4-1",
      usage_info: { pages_processed: 1, doc_size_bytes: 3 },
    });

    const result = await mistralMediaUnderstandingProvider.extractDocumentText!({
      buffer: Buffer.from("pdf"),
      fileName: "doc.pdf",
      mime: "application/pdf",
      pageNumbers: [1],
      apiKey: "test-mistral-key",
      timeoutMs: 5000,
      fetchFn,
    });

    expect(result.pages[0]?.blocks).toEqual([
      {
        type: "future_layout_block",
        content: "Future content",
        tableId: "future-table",
        imageId: "future-image",
        topLeftX: 1,
        topLeftY: 2,
        bottomRightX: 10,
        bottomRightY: 20,
      },
    ]);
  });

  it.each([
    {
      name: "blank known-block content",
      page: {
        index: 0,
        markdown: "Hello",
        images: [],
        dimensions: null,
        blocks: [
          {
            type: "text",
            content: "   ",
            top_left_x: 1,
            top_left_y: 2,
            bottom_right_x: 10,
            bottom_right_y: 20,
          },
        ],
      },
      error: "invalid block at page position 0, block 0",
    },
    {
      name: "reversed block bounds",
      page: {
        index: 0,
        markdown: "Hello",
        images: [],
        dimensions: null,
        blocks: [
          {
            type: "text",
            content: "Hello",
            top_left_x: 11,
            top_left_y: 2,
            bottom_right_x: 10,
            bottom_right_y: 20,
          },
        ],
      },
      error: "invalid block at page position 0, block 0",
    },
    {
      name: "blank table content",
      page: {
        index: 0,
        markdown: "Hello",
        images: [],
        dimensions: null,
        tables: [{ id: "tbl-1", content: "  ", format: "markdown" }],
      },
      error: "invalid table at page position 0, table 0",
    },
    {
      name: "non-positive dimensions",
      page: {
        index: 0,
        markdown: "Hello",
        images: [],
        dimensions: { dpi: 0, height: 100, width: 100 },
      },
      error: "invalid page at position 0",
    },
    {
      name: "blank hyperlink",
      page: {
        index: 0,
        markdown: "Hello",
        images: [],
        dimensions: null,
        hyperlinks: ["   "],
      },
      error: "invalid page at position 0",
    },
    {
      name: "negative word-confidence start index",
      page: {
        index: 0,
        markdown: "Hello",
        images: [],
        dimensions: null,
        confidence_scores: {
          average_page_confidence_score: 0.9,
          minimum_page_confidence_score: 0.8,
          word_confidence_scores: [{ text: "Hello", confidence: 0.9, start_index: -1 }],
        },
      },
      error: "invalid page at position 0",
    },
  ])("rejects $name", ({ page, error }) =>
    withFrozenClock(async () => {
      const { fetchFn } = createRequestCaptureJsonFetch({
        pages: [page],
        model: "mistral-ocr-4-1",
        usage_info: { pages_processed: 1, doc_size_bytes: 3 },
      });

      await expect(
        mistralMediaUnderstandingProvider.extractDocumentText!({
          buffer: Buffer.from("pdf"),
          fileName: "doc.pdf",
          mime: "application/pdf",
          pageNumbers: [1],
          apiKey: "test-key",
          timeoutMs: 5000,
          fetchFn,
        }),
      ).rejects.toThrow(error);
    }),
  );

  it("rejects malformed OCR image metadata", async () => {
    const { fetchFn } = createRequestCaptureJsonFetch({
      pages: [
        {
          index: 0,
          markdown: "Hello",
          images: [{ top_left_x: 1 }],
          dimensions: null,
        },
      ],
      model: "mistral-ocr-4-1",
      usage_info: { pages_processed: 1, doc_size_bytes: 3 },
    });

    await expect(
      mistralMediaUnderstandingProvider.extractDocumentText!({
        buffer: Buffer.from("pdf"),
        fileName: "doc.pdf",
        mime: "application/pdf",
        pageNumbers: [1],
        apiKey: "test-mistral-key",
        timeoutMs: 5000,
        fetchFn,
      }),
    ).rejects.toThrow("invalid image at page position 0, image 0");
  });

  it("rejects malformed image payload metadata", () =>
    withFrozenClock(async () => {
      const { fetchFn } = createRequestCaptureJsonFetch({
        pages: [
          {
            index: 0,
            markdown: "Hello",
            images: [
              {
                id: "img-1",
                top_left_x: null,
                top_left_y: null,
                bottom_right_x: null,
                bottom_right_y: null,
                image_base64: { invalid: true },
              },
            ],
            dimensions: null,
          },
        ],
        model: "mistral-ocr-4-1",
        usage_info: { pages_processed: 1, doc_size_bytes: 3 },
      });

      await expect(
        mistralMediaUnderstandingProvider.extractDocumentText!({
          buffer: Buffer.from("pdf"),
          fileName: "doc.pdf",
          mime: "application/pdf",
          pageNumbers: [1],
          apiKey: "test-mistral-key",
          timeoutMs: 5000,
          fetchFn,
        }),
      ).rejects.toThrow("invalid image at page position 0, image 0");
    }));

  it("rejects pages outside the requested provider selection", async () => {
    const { fetchFn } = createRequestCaptureJsonFetch({
      pages: [{ index: 1, markdown: "Unexpected", images: [], dimensions: null }],
      model: "mistral-ocr-4-1",
      usage_info: { pages_processed: 1, doc_size_bytes: 3 },
    });

    await expect(
      mistralMediaUnderstandingProvider.extractDocumentText!({
        buffer: Buffer.from("pdf"),
        fileName: "doc.pdf",
        mime: "application/pdf",
        apiKey: "test-mistral-key",
        pageNumbers: [1],
        timeoutMs: 5000,
        fetchFn,
      }),
    ).rejects.toThrow("unrequested page index 1");
  });

  it("rejects a partial provider response for an explicit page selection", async () => {
    const { fetchFn } = createRequestCaptureJsonFetch({
      pages: [{ index: 0, markdown: "First", images: [], dimensions: null }],
      model: "mistral-ocr-4-1",
      usage_info: { pages_processed: 1, doc_size_bytes: 3 },
    });

    await expect(
      mistralMediaUnderstandingProvider.extractDocumentText!({
        buffer: Buffer.from("pdf"),
        fileName: "doc.pdf",
        mime: "application/pdf",
        apiKey: "test-mistral-key",
        pageNumbers: [1, 2],
        timeoutMs: 5000,
        fetchFn,
      }),
    ).rejects.toThrow("omitted requested page index 1");
  });

  it("rejects malformed usage metadata", async () => {
    const { fetchFn } = createRequestCaptureJsonFetch({
      pages: [{ index: 0, markdown: "Hello", images: [], dimensions: null }],
      model: "mistral-ocr-4-1",
      usage_info: { pages_processed: "1" },
    });

    await expect(
      mistralMediaUnderstandingProvider.extractDocumentText!({
        buffer: Buffer.from("pdf"),
        fileName: "doc.pdf",
        mime: "application/pdf",
        pageNumbers: [1],
        apiKey: "test-mistral-key",
        timeoutMs: 5000,
        fetchFn,
      }),
    ).rejects.toThrow("invalid usage info");
  });

  it("rejects usage counts that disagree with the returned pages", async () => {
    const { fetchFn } = createRequestCaptureJsonFetch({
      pages: [{ index: 0, markdown: "Hello", images: [], dimensions: null }],
      model: "mistral-ocr-4-1",
      usage_info: { pages_processed: 2, doc_size_bytes: 3 },
    });

    await expect(
      mistralMediaUnderstandingProvider.extractDocumentText!({
        buffer: Buffer.from("pdf"),
        fileName: "doc.pdf",
        mime: "application/pdf",
        pageNumbers: [1],
        apiKey: "test-mistral-key",
        timeoutMs: 5000,
        fetchFn,
      }),
    ).rejects.toThrow("invalid usage info");
  });

  it("uses the canonical OCR base URL and preserves null usage fields", async () => {
    const { fetchFn, getRequest } = createRequestCaptureJsonFetch({
      pages: [{ index: 0, markdown: "Hello", images: [], dimensions: null }],
      model: "mistral-ocr-4-1",
      usage_info: { pages_processed: 1, doc_size_bytes: null },
    });

    const result = await mistralMediaUnderstandingProvider.extractDocumentText!({
      buffer: Buffer.from("pdf"),
      fileName: "doc.pdf",
      mime: "application/pdf",
      pageNumbers: [1],
      apiKey: "test-mistral-key",
      baseUrl: "https://api.mistral.ai/v1/",
      timeoutMs: 5000,
      fetchFn,
    });

    expect(getRequest().url).toBe("https://api.mistral.ai/v1/ocr");
    expect(result.model).toBe("mistral-ocr-4-1");
    expect(result.usage).toEqual({ pagesProcessed: 1, documentSizeBytes: null });
  });
});
