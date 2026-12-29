import { beforeEach, describe, expect, it, vi } from "vitest";
import { prepareMediaCapabilityProviders } from "../../plugins/capability-provider-runtime.js";
import { createPluginMetadataSnapshotFixture } from "../../plugins/plugin-metadata.test-support.js";
import { createEmptyPluginRegistry } from "../../plugins/registry-empty.js";
import { AsyncWorkScope } from "../../shared/async-work-scope.js";
import { createDeferredCore } from "../../shared/deferred.js";

const openPdfMock = vi.hoisted(() => vi.fn());
const resolveApiKeyForProviderCoreMock = vi.hoisted(() => vi.fn());
const requireApiKeyMock = vi.hoisted(() => vi.fn());

vi.mock("clawpdf", async (importOriginal) => ({
  ...(await importOriginal<typeof import("clawpdf")>()),
  openPdf: openPdfMock,
}));
vi.mock("../model-auth.js", async () => {
  const actual = await vi.importActual<typeof import("../model-auth.js")>("../model-auth.js");
  return {
    ...actual,
    resolveApiKeyForProviderCore: resolveApiKeyForProviderCoreMock,
    requireApiKey: requireApiKeyMock,
  };
});

import { extractPdfBatch } from "./pdf-tool.batch.js";
import {
  extractPdfWithProvider as extractPreparedPdf,
  prepareProviderPdf,
  findPreparedDocumentExtractor,
  resolvePdfExtractionRoute,
} from "./pdf-tool.extract.js";

async function resolveProviderPdfPageNumbers(params: Parameters<typeof prepareProviderPdf>[0]) {
  return (await prepareProviderPdf(params)).pageNumbers;
}

async function extractPdfWithProvider(
  params: Omit<
    Parameters<typeof extractPreparedPdf>[0],
    "pageNumbers" | "documentPageCount" | "extractDocumentText"
  > & {
    maxPages: number;
    pageNumbers?: number[];
  },
) {
  const { extractDocumentText, limits } = findPreparedDocumentExtractor(params);
  const pdf = await prepareProviderPdf({ ...params, fileName: params.filename, limits });
  return extractPreparedPdf({ ...params, ...pdf, extractDocumentText });
}

function stubDocument(pageCount: number) {
  const dispose = vi.fn(async () => {});
  openPdfMock.mockResolvedValue({ pageCount, [Symbol.asyncDispose]: dispose });
  return dispose;
}

describe("resolveProviderPdfPageNumbers", () => {
  beforeEach(() => {
    openPdfMock.mockReset();
  });

  it("bounds an unfiltered provider request to the actual document page count", async () => {
    const dispose = stubDocument(3);

    await expect(
      resolveProviderPdfPageNumbers({
        buffer: Buffer.from("pdf"),
        fileName: "short.pdf",
        maxPages: 20,
      }),
    ).resolves.toEqual([1, 2, 3]);
    expect(dispose).toHaveBeenCalledOnce();
  });

  it("caps an unfiltered provider request at the configured maximum", async () => {
    stubDocument(25);

    await expect(
      resolveProviderPdfPageNumbers({
        buffer: Buffer.from("pdf"),
        fileName: "long.pdf",
        maxPages: 2,
      }),
    ).resolves.toEqual([1, 2]);
  });

  it("preserves a valid explicit selection", async () => {
    stubDocument(8);

    await expect(
      resolveProviderPdfPageNumbers({
        buffer: Buffer.from("pdf"),
        fileName: "selected.pdf",
        maxPages: 20,
        pageNumbers: [2, 7],
      }),
    ).resolves.toEqual([2, 7]);
  });

  it("rejects duplicate explicit pages before opening the PDF", async () => {
    await expect(
      resolveProviderPdfPageNumbers({
        buffer: Buffer.from("pdf"),
        fileName: "duplicate.pdf",
        maxPages: 20,
        pageNumbers: [2, 2],
      }),
    ).rejects.toThrow("pages includes duplicate page 2");
    expect(openPdfMock).not.toHaveBeenCalled();
  });

  it("rejects an unsafe provider page cap before opening the PDF", async () => {
    await expect(
      resolveProviderPdfPageNumbers({
        buffer: Buffer.from("pdf"),
        fileName: "unsafe-cap.pdf",
        maxPages: 0,
      }),
    ).rejects.toThrow("pdfMaxPages must be a positive integer");
    expect(openPdfMock).not.toHaveBeenCalled();
  });

  it("rejects explicit pages beyond pdfMaxPages before opening the PDF", async () => {
    await expect(
      resolveProviderPdfPageNumbers({
        buffer: Buffer.from("pdf"),
        fileName: "too-deep.pdf",
        maxPages: 20,
        pageNumbers: [21],
      }),
    ).rejects.toThrow("pages includes page 21, which exceeds pdfMaxPages (20)");
    expect(openPdfMock).not.toHaveBeenCalled();
  });

  it("rejects an explicit page beyond the document before provider OCR", async () => {
    const dispose = stubDocument(2);

    await expect(
      resolveProviderPdfPageNumbers({
        buffer: Buffer.from("pdf"),
        fileName: "short.pdf",
        maxPages: 20,
        pageNumbers: [1, 3],
      }),
    ).rejects.toThrow("pages includes page 3, but short.pdf has 2 pages");
    expect(dispose).toHaveBeenCalledOnce();
  });

  it("disposes the PDF when cancellation arrives after opening it", async () => {
    const controller = new AbortController();
    const dispose = vi.fn(async () => {});
    openPdfMock.mockImplementation(async () => {
      controller.abort(new Error("cancelled page preflight"));
      return { pageCount: 2, [Symbol.asyncDispose]: dispose };
    });

    await expect(
      resolveProviderPdfPageNumbers({
        buffer: Buffer.from("pdf"),
        fileName: "cancelled.pdf",
        maxPages: 20,
        signal: controller.signal,
      }),
    ).rejects.toThrow("cancelled page preflight");
    expect(dispose).toHaveBeenCalledOnce();
  });
});

describe("extractPdfWithProvider", () => {
  beforeEach(() => {
    openPdfMock.mockReset();
    resolveApiKeyForProviderCoreMock.mockReset();
    requireApiKeyMock.mockReset();
    resolveApiKeyForProviderCoreMock.mockResolvedValue({
      apiKey: "resolved-mistral-key",
      source: "fixture auth",
      mode: "api-key",
    });
    requireApiKeyMock.mockReturnValue("resolved-mistral-key");
  });

  it("uses an admitted OCR owner from an incomplete registry without expanding an explicit empty list", async () => {
    stubDocument(1);
    const pluginRegistry = createEmptyPluginRegistry();
    const extractDocumentText = vi
      .fn()
      .mockResolvedValue({ text: "ok", pages: [{ index: 0, markdown: "ok" }] });
    pluginRegistry.mediaUnderstandingProviders.push({
      pluginId: "mistral",
      source: "test",
      provider: {
        id: "mistral",
        documentExtractionModels: { pdf: "mistral-ocr-4-1" },
        extractDocumentText,
      },
    });
    const ids = ["mistral", "unrelated"];
    const config = { plugins: { allow: ids } };
    const metadataSnapshot = createPluginMetadataSnapshotFixture({
      plugins: ids.map((id) => ({ id, contracts: { mediaUnderstandingProviders: [id] } })),
    });
    const mediaCapabilityProviders = prepareMediaCapabilityProviders({
      cfg: config,
      registry: pluginRegistry,
      pluginMetadataSnapshot: metadataSnapshot,
    });
    expect(mediaCapabilityProviders.mediaUnderstandingProviders).toBeUndefined();
    const preparedRuntime = {
      agentDir: "/tmp/agent",
      config,
      pluginRegistry,
      metadataSnapshot,
      mediaCapabilityProviders,
    };
    const input = {
      preparedRuntime,
      route: {
        kind: "provider" as const,
        provider: "mistral",
        model: "mistral-ocr-4-1",
        source: "config" as const,
      },
      loadedPdfs: [{ buffer: Buffer.from("prepared"), fileName: "ready.pdf" }],
      maxPages: 1,
      onAcquired: vi.fn(),
      assertModelCurrent: vi.fn(),
    };
    await expect(extractPdfBatch(input)).resolves.toMatchObject({ contents: [{ text: "ok" }] });
    await expect(
      extractPdfBatch({
        ...input,
        preparedRuntime: {
          ...preparedRuntime,
          mediaCapabilityProviders: { mediaUnderstandingProviders: [] },
        },
      }),
    ).rejects.toThrow("not available");
    expect(resolveApiKeyForProviderCoreMock).toHaveBeenCalledOnce();
    expect(extractDocumentText).toHaveBeenCalledOnce();
  });

  it.each([
    { reason: "too short", error: "last.pdf has 1 page", opened: 2, disposed: 2 },
    { reason: "encrypted", error: "password", opened: 2, disposed: 1 },
    { reason: "too many pages", error: "full-document page limit", opened: 2, disposed: 2 },
    { reason: "too many bytes", error: "byte limit", opened: 1, disposed: 1 },
  ])(
    "validates the entire batch before uploading when the second PDF is $reason",
    async ({ reason, error, opened, disposed }) => {
      const dispose = vi.fn(async () => {});
      openPdfMock.mockResolvedValueOnce({ pageCount: 2, [Symbol.asyncDispose]: dispose });
      if (reason === "encrypted") {
        openPdfMock.mockRejectedValueOnce(new Error("PDF requires a password"));
      } else if (reason !== "too many bytes") {
        openPdfMock.mockResolvedValueOnce({
          pageCount: reason === "too many pages" ? 1001 : 1,
          [Symbol.asyncDispose]: dispose,
        });
      }
      const extractDocumentText = vi.fn();
      const preparedRuntime = {
        config: {},
        agentDir: "/tmp/agent",
        mediaCapabilityProviders: {
          mediaUnderstandingProviders: [
            {
              id: "mistral",
              documentExtractionLimits: { pdf: { maxPages: 1000, maxBytes: 5 } },
              documentExtractionModels: { pdf: "mistral-ocr-4-1" },
              extractDocumentText,
            },
          ],
        },
      };
      await expect(
        extractPdfBatch({
          route: {
            kind: "provider",
            provider: "mistral",
            model: "mistral-ocr-4-1",
            source: "config",
          },
          loadedPdfs: [
            { buffer: Buffer.from("safe"), fileName: "first.pdf" },
            {
              buffer: Buffer.from(reason === "too many bytes" ? "oversize" : "last"),
              fileName: "last.pdf",
            },
          ],
          preparedRuntime,
          maxPages: 20,
          pageNumbers: [2],
          onAcquired: vi.fn(),
          assertModelCurrent: vi.fn(),
        }),
      ).rejects.toThrow(error);
      expect(openPdfMock).toHaveBeenCalledTimes(opened);
      expect(dispose).toHaveBeenCalledTimes(disposed);
      expect(resolveApiKeyForProviderCoreMock).not.toHaveBeenCalled();
      expect(extractDocumentText).not.toHaveBeenCalled();
    },
  );

  it("uses the page count from each preflight without reopening PDFs for upload", async () => {
    for (const pageCount of [1, 3]) {
      openPdfMock.mockResolvedValueOnce({
        pageCount,
        [Symbol.asyncDispose]: vi.fn(async () => {}),
      });
    }
    const extractDocumentText = vi
      .fn()
      .mockResolvedValue({ text: "ok", pages: [{ index: 0, markdown: "ok" }] });
    await extractPdfBatch({
      route: { kind: "provider", provider: "mistral", model: "mistral-ocr-4-1", source: "config" },
      loadedPdfs: [
        { buffer: Buffer.from("A"), fileName: "first.pdf" },
        { buffer: Buffer.from("B"), fileName: "last.pdf" },
      ],
      preparedRuntime: {
        config: {},
        agentDir: "/tmp/agent",
        mediaCapabilityProviders: {
          mediaUnderstandingProviders: [
            {
              id: "mistral",
              documentExtractionModels: { pdf: "mistral-ocr-4-1" },
              extractDocumentText,
            },
          ],
        },
      },
      maxPages: 2,
      onAcquired: vi.fn(),
      assertModelCurrent: vi.fn(),
    });
    expect(openPdfMock).toHaveBeenCalledTimes(2);
    expect(extractDocumentText).toHaveBeenNthCalledWith(
      1,
      expect.objectContaining({ documentPageCount: 1, pageNumbers: [1] }),
    );
    expect(extractDocumentText).toHaveBeenNthCalledWith(
      2,
      expect.objectContaining({ documentPageCount: 3, pageNumbers: [1, 2] }),
    );
  });

  it("deduplicates document bytes, preserves cached values, and isolates runtime generations", async () => {
    stubDocument(1);
    const extractDocumentText = vi.fn(async () => ({
      text: "<!-- page:1 -->\nTotal 12.75 €",
      model: "mistral-ocr-4-1",
      pages: [{ index: 0, markdown: "Total 12.75 €" }],
    }));
    const runtime = () => ({
      config: {},
      mediaCapabilityProviders: {
        mediaUnderstandingProviders: [
          {
            id: "mistral",
            documentExtractionModels: { pdf: "mistral-ocr-4-1" },
            extractDocumentText,
          },
        ],
      },
    });
    const preparedModelRuntime = runtime();
    const input = {
      route: {
        kind: "provider" as const,
        provider: "mistral",
        model: "mistral-ocr-4-1",
        source: "config" as const,
      },
      preparedModelRuntime,
      agentDir: "/tmp/agent",
      buffer: Buffer.from("same PDF"),
      filename: "first.pdf",
      maxPages: 20,
    };
    const first = await extractPdfWithProvider(input);
    first.pages[0]!.markdown = "mutated caller value";
    const cached = await extractPdfWithProvider({
      ...input,
      filename: "same-bytes-another-path.pdf",
    });
    expect(cached.cacheHit).toBe(true);
    expect(cached.pages[0]?.markdown).toBe("Total 12.75 €");
    expect(extractDocumentText).toHaveBeenCalledOnce();
    expect(resolveApiKeyForProviderCoreMock).toHaveBeenCalledTimes(2);
    await expect(
      extractPdfWithProvider({ ...input, preparedModelRuntime: runtime() }),
    ).resolves.toMatchObject({ cacheHit: false });
    expect(extractDocumentText).toHaveBeenCalledTimes(2);
  });

  it("shares concurrent uploads while cancellation remains owned by each consumer", async () => {
    stubDocument(1);
    const started = createDeferredCore();
    const finished = createDeferredCore<{
      text: string;
      pages: { index: number; markdown: string }[];
    }>();
    let sharedSignal: AbortSignal | undefined;
    const extractDocumentText = vi.fn(async (request: { signal?: AbortSignal }) => {
      sharedSignal = request.signal;
      started.resolve();
      return await finished.promise;
    });
    const input = {
      route: {
        kind: "provider" as const,
        provider: "mistral",
        model: "mistral-ocr-4-1",
        source: "config" as const,
      },
      preparedModelRuntime: {
        config: {},
        mediaCapabilityProviders: {
          mediaUnderstandingProviders: [
            {
              id: "mistral",
              documentExtractionModels: { pdf: "mistral-ocr-4-1" },
              extractDocumentText,
            },
          ],
        },
      },
      agentDir: "/tmp/agent",
      buffer: Buffer.from("concurrent PDF"),
      filename: "first.pdf",
      maxPages: 20,
    };
    const controller = new AbortController();
    const first = extractPdfWithProvider({ ...input, signal: controller.signal });
    const firstRejected = expect(first).rejects.toThrow("first consumer cancelled");
    await started.promise;
    const joinedAuth = createDeferredCore();
    resolveApiKeyForProviderCoreMock.mockImplementationOnce(async () => {
      joinedAuth.resolve();
      return { apiKey: "resolved-mistral-key", source: "fixture auth" };
    });
    const second = extractPdfWithProvider({ ...input, filename: "other-path.pdf" });
    await joinedAuth.promise;
    await Promise.resolve();
    controller.abort(new Error("first consumer cancelled"));
    await firstRejected;
    expect(sharedSignal?.aborted).toBe(false);
    finished.resolve({ text: "kept diagram", pages: [{ index: 0, markdown: "kept diagram" }] });
    await expect(second).resolves.toMatchObject({ text: "kept diagram", cacheHit: true });
    expect(extractDocumentText).toHaveBeenCalledOnce();
    await expect(extractPdfWithProvider(input)).resolves.toMatchObject({ cacheHit: true });
  });

  it("aborts a shared upload when its last consumer leaves and does not admit stale cache data", async () => {
    stubDocument(1);
    const started = createDeferredCore();
    const settled = createDeferredCore();
    let sharedSignal: AbortSignal | undefined;
    const extractDocumentText = vi.fn(async (request: { signal?: AbortSignal }) => {
      sharedSignal = request.signal;
      started.resolve();
      await settled.promise;
      return { text: "stale", pages: [{ index: 0, markdown: "stale" }] };
    });
    const input = {
      route: {
        kind: "provider" as const,
        provider: "mistral",
        model: "mistral-ocr-4-1",
        source: "config" as const,
      },
      preparedModelRuntime: {
        config: {},
        mediaCapabilityProviders: {
          mediaUnderstandingProviders: [
            {
              id: "mistral",
              documentExtractionModels: { pdf: "mistral-ocr-4-1" },
              extractDocumentText,
            },
          ],
        },
      },
      agentDir: "/tmp/agent",
      buffer: Buffer.from("cancelled shared PDF"),
      filename: "first.pdf",
      maxPages: 20,
    };
    const controller = new AbortController();
    const owner = new AsyncWorkScope();
    const operation = owner.run(() =>
      extractPdfWithProvider({ ...input, signal: controller.signal }),
    );
    const rejected = expect(operation).rejects.toThrow("last consumer cancelled");
    await started.promise;
    try {
      controller.abort(new Error("last consumer cancelled"));
      await rejected;
      expect(sharedSignal?.aborted).toBe(true);
      await expect(extractPdfWithProvider(input)).rejects.toThrow(
        "All PDF extraction consumers cancelled",
      );
      expect(extractDocumentText).toHaveBeenCalledOnce();
      expect(owner.hasPendingWork).toBe(true);
    } finally {
      const cleanup = owner.drain();
      settled.resolve();
      await cleanup;
    }
    expect(owner.hasPendingWork).toBe(false);
  });

  it("does not reuse failed OCR or a result completed after cancellation", async () => {
    stubDocument(1);
    const controller = new AbortController();
    const extractDocumentText = vi
      .fn()
      .mockRejectedValueOnce(new Error("allowance exhausted"))
      .mockImplementationOnce(async () => {
        controller.abort(new Error("cancelled OCR"));
        return { text: "cancelled result", pages: [{ index: 0, markdown: "cancelled result" }] };
      })
      .mockResolvedValueOnce({
        text: "valid result",
        pages: [{ index: 0, markdown: "valid result" }],
      });
    const input = {
      route: {
        kind: "provider" as const,
        provider: "mistral",
        model: "mistral-ocr-4-1",
        source: "config" as const,
      },
      preparedModelRuntime: {
        config: {},
        mediaCapabilityProviders: {
          mediaUnderstandingProviders: [
            {
              id: "mistral",
              documentExtractionModels: { pdf: "mistral-ocr-4-1" },
              extractDocumentText,
            },
          ],
        },
      },
      agentDir: "/tmp/agent",
      buffer: Buffer.from("PDF"),
      filename: "document.pdf",
      maxPages: 20,
    };
    await expect(extractPdfWithProvider(input)).rejects.toThrow("allowance exhausted");
    await expect(extractPdfWithProvider({ ...input, signal: controller.signal })).rejects.toThrow(
      "cancelled OCR",
    );
    await expect(extractPdfWithProvider(input)).resolves.toMatchObject({
      text: "valid result",
      cacheHit: false,
    });
    expect(extractDocumentText).toHaveBeenCalledTimes(3);
  });

  it("evicts old successful extractions at the bounded generation cache size", async () => {
    stubDocument(1);
    const extractDocumentText = vi.fn(async () => ({
      text: "ok",
      pages: [{ index: 0, markdown: "ok" }],
    }));
    const input = {
      route: {
        kind: "provider" as const,
        provider: "mistral",
        model: "mistral-ocr-4-1",
        source: "config" as const,
      },
      preparedModelRuntime: {
        config: {},
        mediaCapabilityProviders: {
          mediaUnderstandingProviders: [
            {
              id: "mistral",
              documentExtractionModels: { pdf: "mistral-ocr-4-1" },
              extractDocumentText,
            },
          ],
        },
      },
      agentDir: "/tmp/agent",
      buffer: Buffer.from("PDF 0"),
      filename: "document.pdf",
      maxPages: 20,
    };
    for (let index = 0; index < 9; index++) {
      await extractPdfWithProvider({ ...input, buffer: Buffer.from(`PDF ${index}`) });
    }
    await expect(extractPdfWithProvider(input)).resolves.toMatchObject({ cacheHit: false });
    expect(extractDocumentText).toHaveBeenCalledTimes(10);
  });

  it("uses the admitted provider hook, config, auth, and exact one-based pages", async () => {
    stubDocument(3);
    const extractDocumentText = vi.fn(async () => ({
      text: "<!-- page:1 -->\nExtracted",
      model: "mistral-ocr-4-1",
      pages: [{ index: 0, markdown: "Extracted" }],
    }));
    const config = {
      models: {
        providers: {
          mistral: {
            baseUrl: "https://ocr.example.invalid/v1",
            headers: { "X-Trace": "fixture-trace" },
            request: { allowPrivateNetwork: false },
            models: [],
          },
        },
      },
    };
    const preparedModelRuntime = {
      config,
      mediaCapabilityProviders: {
        mediaUnderstandingProviders: [
          {
            id: "Mistral",
            capabilities: [],
            documentExtractionModels: { pdf: "mistral-ocr-4-1" },
            extractDocumentText,
          },
        ],
      },
    };

    await expect(
      extractPdfWithProvider({
        route: {
          kind: "provider",
          provider: "mistral",
          model: "mistral-ocr-4-1",
          source: "config",
        },
        preparedModelRuntime,
        agentDir: "/tmp/agent",
        workspaceDir: "/tmp/workspace",
        buffer: Buffer.from("pdf"),
        filename: "document.pdf",
        maxPages: 20,
      }),
    ).resolves.toMatchObject({ model: "mistral-ocr-4-1" });

    expect(resolveApiKeyForProviderCoreMock).toHaveBeenCalledWith(
      expect.objectContaining({
        provider: "mistral",
        cfg: config,
        agentDir: "/tmp/agent",
        workspaceDir: "/tmp/workspace",
        modelId: "mistral-ocr-4-1",
        modelBaseUrl: "https://ocr.example.invalid/v1",
        secretSentinels: true,
      }),
    );
    expect(requireApiKeyMock).toHaveBeenCalledWith(
      expect.objectContaining({ apiKey: "resolved-mistral-key" }),
      "mistral",
    );
    expect(extractDocumentText).toHaveBeenCalledWith(
      expect.objectContaining({
        fileName: "document.pdf",
        mime: "application/pdf",
        documentPageCount: 3,
        apiKey: "resolved-mistral-key",
        auth: {
          kind: "api-key",
          apiKey: "resolved-mistral-key",
          source: "fixture auth",
        },
        baseUrl: "https://ocr.example.invalid/v1",
        headers: { "X-Trace": "fixture-trace" },
        request: { allowPrivateNetwork: false },
        model: "mistral-ocr-4-1",
        pageNumbers: [1, 2, 3],
        includeBlocks: true,
        confidenceScoresGranularity: "block",
        tableFormat: "markdown",
        timeoutMs: 180_000,
      }),
    );
  });

  it("fails closed when the active generation did not admit the extraction provider", async () => {
    stubDocument(1);

    await expect(
      extractPdfWithProvider({
        route: {
          kind: "provider",
          provider: "mistral",
          model: "mistral-ocr-4-1",
          source: "tool",
        },
        preparedModelRuntime: {
          config: {},
          mediaCapabilityProviders: { mediaUnderstandingProviders: [] },
        },
        agentDir: "/tmp/agent",
        buffer: Buffer.from("pdf"),
        filename: "document.pdf",
        maxPages: 20,
      }),
    ).rejects.toThrow(
      "PDF extraction provider mistral is not available in the active runtime generation",
    );
    expect(resolveApiKeyForProviderCoreMock).not.toHaveBeenCalled();
  });
});

describe("resolvePdfExtractionRoute", () => {
  it("uses configured provider extraction by default", () => {
    expect(
      resolvePdfExtractionRoute({
        args: {},
        config: {
          agents: { defaults: { pdfExtractionModel: "mistral/mistral-ocr-4-1" } },
        },
      }),
    ).toEqual({
      kind: "provider",
      provider: "mistral",
      model: "mistral-ocr-4-1",
      source: "config",
    });
  });

  it("lets an explicit provider override the configured route", () => {
    expect(
      resolvePdfExtractionRoute({
        args: { extractionModel: "example/custom-ocr" },
        config: {
          agents: { defaults: { pdfExtractionModel: "mistral/mistral-ocr-4-1" } },
        },
      }),
    ).toEqual({
      kind: "provider",
      provider: "example",
      model: "custom-ocr",
      source: "tool",
    });
  });

  it("lets local mode override configured provider extraction", () => {
    expect(
      resolvePdfExtractionRoute({
        args: { extraction: "local" },
        config: {
          agents: { defaults: { pdfExtractionModel: "mistral/mistral-ocr-4-1" } },
        },
      }),
    ).toEqual({ kind: "local", source: "tool" });
  });

  it("rejects a provider override combined with local mode", () => {
    expect(() =>
      resolvePdfExtractionRoute({
        args: { extraction: "local", extractionModel: "mistral/mistral-ocr-4-1" },
      }),
    ).toThrow("extractionModel cannot be used when extraction is local");
  });

  it("rejects unsupported extraction modes", () => {
    expect(() =>
      resolvePdfExtractionRoute({
        args: { extraction: "provider" },
      }),
    ).toThrow('extraction must be "auto" or "local"');
  });

  it.each([
    ["tool override", { args: { extractionModel: "mistral-ocr-4-1" } }],
    [
      "configured route",
      {
        args: {},
        config: { agents: { defaults: { pdfExtractionModel: "mistral-ocr-4-1" } } },
      },
    ],
  ])("rejects a malformed %s", (_name, input) => {
    expect(() => resolvePdfExtractionRoute(input)).toThrow("must use provider/model format");
  });
});
