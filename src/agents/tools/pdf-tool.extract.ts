import { createHash } from "node:crypto";
import { normalizeOptionalString } from "@openclaw/normalization-core/string-coerce";
import { resolveMergedModelProviderConfig } from "../../config/model-provider-config.js";
import type { OpenClawConfig } from "../../config/types.openclaw.js";
import { normalizeMediaProviderId } from "../../media-understanding/provider-registry.js";
import type { MediaUnderstandingProvider } from "../../media-understanding/provider-types.js";
import type { DocumentTextExtractionResult } from "../../media-understanding/types.js";
import { assertProviderAuthAuthority } from "../../plugins/provider-auth-authority.js";
import { trackAsyncWork } from "../../shared/async-work-scope.js";
import { abortable } from "../embedded-agent-runner/run/abortable.js";
import {
  applySecretRefHeaderSentinels,
  requireApiKey,
  resolveApiKeyForProviderCore,
} from "../model-auth.js";
import {
  attachModelProviderRequestTransport,
  getModelProviderRequestTransport,
  sanitizeConfiguredModelProviderRequest,
} from "../provider-request-config.js";
import { ToolInputError } from "./common.js";
import type { PdfAnalysisContent } from "./pdf-tool.helpers.js";

type ExtractionRuntime = {
  config: OpenClawConfig;
  mediaCapabilityProviders?: {
    mediaUnderstandingProviders?: readonly MediaUnderstandingProvider[];
  };
};

const DEFAULT_EXTRACTION_TIMEOUT_MS = 180_000;
const MAX_EXTRACTION_CACHE_BYTES = 8 * 1024 * 1024;
const MAX_EXTRACTION_CACHE_ENTRIES = 8;
const extractionCaches = new WeakMap<
  ExtractionRuntime,
  Map<string, { result: DocumentTextExtractionResult; bytes: number }>
>();

type PendingExtraction = {
  promise: Promise<DocumentTextExtractionResult>;
  controller: AbortController;
  consumers: number;
  settled: boolean;
};
const pendingExtractions = new WeakMap<ExtractionRuntime, Map<string, PendingExtraction>>();

export type PdfExtractionRoute =
  | { kind: "local"; source: "default" | "tool" }
  | { kind: "provider"; provider: string; model: string; source: "config" | "tool" };

function parseProviderModelRef(value: string, label: string): { provider: string; model: string } {
  const separator = value.indexOf("/");
  const provider = separator > 0 ? normalizeMediaProviderId(value.slice(0, separator)) : "";
  const model = separator > 0 ? value.slice(separator + 1).trim() : "";
  if (!provider || !model) {
    throw new ToolInputError(`${label} must use provider/model format.`);
  }
  return { provider, model };
}

export function resolvePdfExtractionRoute(params: {
  args: Record<string, unknown>;
  config?: OpenClawConfig;
}): PdfExtractionRoute {
  const mode =
    params.args.extraction === undefined ? "auto" : normalizeOptionalString(params.args.extraction);
  const override = normalizeOptionalString(params.args.extractionModel);
  if (mode !== "auto" && mode !== "local") {
    throw new ToolInputError('extraction must be "auto" or "local".');
  }
  if (params.args.extractionModel !== undefined && !override) {
    throw new ToolInputError("extractionModel must use provider/model format.");
  }
  if (mode === "local") {
    if (override) {
      throw new ToolInputError("extractionModel cannot be used when extraction is local.");
    }
    return { kind: "local", source: "tool" };
  }
  if (override) {
    return {
      kind: "provider",
      ...parseProviderModelRef(override, "extractionModel"),
      source: "tool",
    };
  }
  const configured = normalizeOptionalString(params.config?.agents?.defaults?.pdfExtractionModel);
  if (configured) {
    return {
      kind: "provider",
      ...parseProviderModelRef(configured, "agents.defaults.pdfExtractionModel"),
      source: "config",
    };
  }
  return { kind: "local", source: "default" };
}

export function findPreparedDocumentExtractor(params: {
  route: Extract<PdfExtractionRoute, { kind: "provider" }>;
  preparedModelRuntime: ExtractionRuntime;
  providers?: readonly MediaUnderstandingProvider[];
}) {
  const providers =
    params.providers ??
    params.preparedModelRuntime.mediaCapabilityProviders?.mediaUnderstandingProviders ??
    [];
  const provider = providers.find(
    (candidate) => normalizeMediaProviderId(candidate.id) === params.route.provider,
  );
  const extractDocumentText = provider?.extractDocumentText;
  if (
    !provider ||
    !extractDocumentText ||
    provider.documentExtractionModels?.pdf !== params.route.model
  ) {
    throw new Error(
      `PDF extraction provider ${params.route.provider} is not available in the active runtime generation.`,
    );
  }
  return {
    extractDocumentText: extractDocumentText.bind(provider),
    limits: provider.documentExtractionLimits?.pdf,
  };
}

function stringHeaders(
  headers: Record<string, unknown> | undefined,
): Record<string, string> | undefined {
  if (!headers) {
    return undefined;
  }
  const result = Object.fromEntries(
    Object.entries(headers).filter(
      (entry): entry is [string, string] => typeof entry[1] === "string",
    ),
  );
  return Object.keys(result).length > 0 ? result : undefined;
}

export async function prepareProviderPdf(params: {
  limits?: ReturnType<typeof findPreparedDocumentExtractor>["limits"];
  buffer: Buffer;
  fileName: string;
  maxPages: number;
  pageNumbers?: number[];
  signal?: AbortSignal;
}) {
  params.signal?.throwIfAborted();
  if (
    !params.buffer.byteLength ||
    (params.limits && params.buffer.byteLength > params.limits.maxBytes)
  ) {
    throw new ToolInputError(
      `${params.fileName} is empty or exceeds the PDF extraction provider's byte limit.`,
    );
  }
  if (!Number.isSafeInteger(params.maxPages) || params.maxPages < 1) {
    throw new ToolInputError("pdfMaxPages must be a positive integer.");
  }
  if (params.pageNumbers) {
    if (params.pageNumbers.length === 0) {
      throw new ToolInputError("pages must select at least one PDF page.");
    }
    const seen = new Set<number>();
    for (const page of params.pageNumbers) {
      if (!Number.isSafeInteger(page) || page < 1) {
        throw new ToolInputError(`pages includes invalid page ${String(page)}.`);
      }
      if (page > params.maxPages) {
        throw new ToolInputError(
          `pages includes page ${page}, which exceeds pdfMaxPages (${params.maxPages}).`,
        );
      }
      if (seen.has(page)) {
        throw new ToolInputError(`pages includes duplicate page ${page}.`);
      }
      seen.add(page);
    }
  }
  const { openPdf } = await import("clawpdf");
  params.signal?.throwIfAborted();
  await using document = await openPdf(params.buffer);
  params.signal?.throwIfAborted();
  const pageCount = document.pageCount;
  if (params.limits && pageCount > params.limits.maxPages) {
    throw new ToolInputError(
      `${params.fileName} exceeds the PDF extraction provider's full-document page limit (${params.limits.maxPages}).`,
    );
  }
  if (!Number.isSafeInteger(pageCount) || pageCount < 1) {
    throw new Error(`Unable to determine a valid page count for ${params.fileName}.`);
  }
  if (params.pageNumbers) {
    const outOfRange = params.pageNumbers.find((page) => page > pageCount);
    if (outOfRange !== undefined) {
      throw new ToolInputError(
        `pages includes page ${outOfRange}, but ${params.fileName} has ${pageCount} page${pageCount === 1 ? "" : "s"}.`,
      );
    }
    return {
      buffer: params.buffer,
      filename: params.fileName,
      pageNumbers: [...params.pageNumbers],
      documentPageCount: pageCount,
    };
  }
  return {
    buffer: params.buffer,
    filename: params.fileName,
    pageNumbers: Array.from(
      { length: Math.min(params.maxPages, pageCount) },
      (_, index) => index + 1,
    ),
    documentPageCount: pageCount,
  };
}

export async function extractPdfWithProvider(
  params: Awaited<ReturnType<typeof prepareProviderPdf>> & {
    route: Extract<PdfExtractionRoute, { kind: "provider" }>;
    preparedModelRuntime: ExtractionRuntime;
    extractDocumentText: ReturnType<typeof findPreparedDocumentExtractor>["extractDocumentText"];
    agentDir: string;
    workspaceDir?: string;
    signal?: AbortSignal;
    assertResourcesOpen?: () => void;
  },
): Promise<DocumentTextExtractionResult & { cacheHit: boolean; documentPageCount: number }> {
  params.signal?.throwIfAborted();
  params.assertResourcesOpen?.();
  const { pageNumbers, documentPageCount } = params;
  const { extractDocumentText } = params;
  const cfg = params.preparedModelRuntime.config;
  const providerConfig = resolveMergedModelProviderConfig(cfg, params.route.provider);
  const auth = await resolveApiKeyForProviderCore({
    provider: params.route.provider,
    cfg,
    agentDir: params.agentDir,
    ...(params.workspaceDir ? { workspaceDir: params.workspaceDir } : {}),
    modelId: params.route.model,
    ...(providerConfig?.baseUrl ? { modelBaseUrl: providerConfig.baseUrl } : {}),
    secretSentinels: true,
    ...(params.signal ? { signal: params.signal } : {}),
  });
  params.signal?.throwIfAborted();
  params.assertResourcesOpen?.();
  assertProviderAuthAuthority(auth);
  const apiKey = requireApiKey(auth, params.route.provider);
  const headers = stringHeaders(providerConfig?.headers);
  const request = sanitizeConfiguredModelProviderRequest(providerConfig?.request);
  const protectedRequestConfig = applySecretRefHeaderSentinels(
    attachModelProviderRequestTransport(
      { provider: params.route.provider, headers: headers ?? {} },
      request,
    ),
    cfg,
  );
  const protectedHeaders =
    Object.keys(protectedRequestConfig.headers).length > 0
      ? protectedRequestConfig.headers
      : undefined;
  const protectedRequest = getModelProviderRequestTransport(protectedRequestConfig);
  const cacheKey = createHash("sha256")
    .update(params.buffer)
    .update(
      JSON.stringify([
        params.route.provider,
        params.route.model,
        pageNumbers,
        params.agentDir,
        params.workspaceDir,
        auth.profileId,
        auth.accountId,
        auth.source,
      ]),
    )
    .digest("hex");
  let cache = extractionCaches.get(params.preparedModelRuntime);
  if (!cache) {
    cache = new Map();
    extractionCaches.set(params.preparedModelRuntime, cache);
  }
  const cached = cache.get(cacheKey);
  if (cached) {
    cache.delete(cacheKey);
    cache.set(cacheKey, cached);
    return { ...structuredClone(cached.result), documentPageCount, cacheHit: true };
  }
  let pending = pendingExtractions.get(params.preparedModelRuntime);
  if (!pending) {
    pending = new Map();
    pendingExtractions.set(params.preparedModelRuntime, pending);
  }
  let entry = pending.get(cacheKey);
  const reused = Boolean(entry);
  if (!entry) {
    const controller = new AbortController();
    const generationPending = pending;
    const task: PendingExtraction = {
      controller,
      consumers: 0,
      settled: false,
      promise: trackAsyncWork(() =>
        Promise.resolve().then(async () => {
          controller.signal.throwIfAborted();
          assertProviderAuthAuthority(auth);
          const result = await extractDocumentText({
            buffer: params.buffer,
            fileName: params.filename,
            mime: "application/pdf",
            apiKey,
            auth: { kind: "api-key", apiKey, source: auth.source },
            ...(providerConfig?.baseUrl ? { baseUrl: providerConfig.baseUrl } : {}),
            ...(protectedHeaders ? { headers: protectedHeaders } : {}),
            ...(protectedRequest ? { request: protectedRequest } : {}),
            model: params.route.model,
            pageNumbers,
            documentPageCount,
            includeBlocks: true,
            confidenceScoresGranularity: "block",
            tableFormat: "markdown",
            timeoutMs: DEFAULT_EXTRACTION_TIMEOUT_MS,
            signal: controller.signal,
          });
          controller.signal.throwIfAborted();
          return result;
        }),
      ).finally(() => {
        task.settled = true;
        if (task.consumers === 0 && generationPending.get(cacheKey) === task) {
          generationPending.delete(cacheKey);
        }
      }),
    };
    entry = task;
    pending.set(cacheKey, task);
  }
  entry.controller.signal.throwIfAborted();
  entry.consumers++;
  try {
    const result = params.signal
      ? await abortable(params.signal, entry.promise)
      : await entry.promise;
    params.signal?.throwIfAborted();
    params.assertResourcesOpen?.();
    assertProviderAuthAuthority(auth);
    const bytes = Buffer.byteLength(JSON.stringify(result));
    if (!cache.has(cacheKey) && bytes <= MAX_EXTRACTION_CACHE_BYTES) {
      let retainedBytes = [...cache.values()].reduce((sum, value) => sum + value.bytes, 0);
      while (
        cache.size > 0 &&
        (cache.size >= MAX_EXTRACTION_CACHE_ENTRIES ||
          retainedBytes + bytes > MAX_EXTRACTION_CACHE_BYTES)
      ) {
        const oldestKey = cache.keys().next().value;
        if (oldestKey === undefined) {
          break;
        }
        retainedBytes -= cache.get(oldestKey)!.bytes;
        cache.delete(oldestKey);
      }
      cache.set(cacheKey, { result: structuredClone(result), bytes });
    }
    return { ...structuredClone(result), documentPageCount, cacheHit: reused };
  } finally {
    entry.consumers--;
    if (entry.consumers === 0) {
      if (entry.settled) {
        if (pending.get(cacheKey) === entry) {
          pending.delete(cacheKey);
        }
      } else {
        entry.controller.abort(new Error("All PDF extraction consumers cancelled."));
      }
    }
  }
}

export function providerPdfContent(
  extracted: Awaited<ReturnType<typeof extractPdfWithProvider>>,
  route: Extract<PdfExtractionRoute, { kind: "provider" }>,
  fileName: string,
  explicit: boolean,
) {
  const images: PdfAnalysisContent["images"] = [];
  const pages = extracted.pages.map(({ markdown: _markdown, images: pageImages, ...page }) => {
    const metadata = pageImages?.map(({ imageBase64, imageMimeType, ...image }) => {
      if (!imageBase64 || !imageMimeType) {
        throw new ToolInputError(
          `PDF OCR omitted image ${image.id} on page ${page.index + 1}; visual analysis cannot proceed.`,
        );
      }
      images.push({
        type: "image",
        data: imageBase64,
        mimeType: imageMimeType,
        pageNumber: page.index + 1,
        imageId: image.id,
      });
      return image;
    });
    return { ...page, ...(metadata ? { images: metadata } : {}) };
  });
  const content: PdfAnalysisContent = {
    text: extracted.text,
    images,
    metadata: {
      pages: {
        processed: pages.map((p) => p.index + 1),
        total: extracted.documentPageCount,
        selection: explicit ? "explicit" : "automatic",
        truncated: !explicit && pages.length < extracted.documentPageCount,
      },
      textTruncated: false,
      imagesTruncated: false,
    },
  };
  const provenance = {
    backend: "provider" as const,
    source: route.source,
    provider: route.provider,
    requestedModel: route.model,
    observedModel: extracted.model,
    documentAnnotation: extracted.documentAnnotation,
    fileName,
    cacheHit: extracted.cacheHit,
    pages,
    usage: extracted.usage,
  };
  return { content, provenance };
}
