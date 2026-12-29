// Mistral provider module implements model/runtime integration.
import {
  transcribeOpenAiCompatibleAudio,
  type DocumentTextExtractionRequest,
  type DocumentTextExtractionResult,
  type MediaUnderstandingProvider,
} from "openclaw/plugin-sdk/media-understanding";
import {
  createProviderHttpError,
  createProviderOperationDeadline,
  createProviderOperationTimeoutResolver,
  executeProviderOperationWithRetry,
  postJsonRequest,
  ProviderHttpError,
  readProviderJsonObjectResponse,
  resolveProviderHttpRequestConfig,
} from "openclaw/plugin-sdk/provider-http";
import { parseMistralOcrResponse } from "./mistral-ocr-response.js";

const DEFAULT_MISTRAL_API_BASE_URL = "https://api.mistral.ai/v1";
const DEFAULT_MISTRAL_AUDIO_MODEL = "voxtral-mini-latest";
export const DEFAULT_MISTRAL_OCR_MODEL = "mistral-ocr-4-1";

const MAX_MISTRAL_OCR_FILE_BYTES = 50_000_000;
const MAX_MISTRAL_OCR_PAGES = 1_000;
const MAX_MISTRAL_OCR_RESPONSE_BYTES = 16 * 1024 * 1024;
const MISTRAL_OCR_RETRY_DELAY_MS = 1_000;
const MISTRAL_OCR_ALLOWANCE_ERROR_RE =
  /allowance|quota|credits?|billing|payment|balance|subscription|spend(?:ing)?[_ -]?limit|insufficient[_ -]?funds|budget|payg|pay[_ -]?as[_ -]?you[_ -]?go/i;

async function extractMistralDocumentText(
  params: DocumentTextExtractionRequest,
): Promise<DocumentTextExtractionResult> {
  params.signal?.throwIfAborted();
  const model = params.model?.trim() || DEFAULT_MISTRAL_OCR_MODEL;
  if (model !== DEFAULT_MISTRAL_OCR_MODEL) {
    throw new Error(`Mistral OCR requires the pinned model ${DEFAULT_MISTRAL_OCR_MODEL}`);
  }
  if (params.mime !== "application/pdf") {
    throw new Error("Mistral PDF OCR requires application/pdf input");
  }
  if (params.buffer.length === 0 || params.buffer.length > MAX_MISTRAL_OCR_FILE_BYTES) {
    throw new Error("Mistral OCR requires a nonempty PDF no larger than 50 MB");
  }
  if (
    params.documentPageCount !== undefined &&
    (!Number.isSafeInteger(params.documentPageCount) ||
      params.documentPageCount < 1 ||
      params.documentPageCount > MAX_MISTRAL_OCR_PAGES)
  ) {
    throw new Error(
      "Mistral OCR document page count must be a positive integer no greater than 1000",
    );
  }
  if (!Array.isArray(params.pageNumbers) || params.pageNumbers.length === 0) {
    throw new Error("Mistral OCR requires an explicit nonempty page selection");
  }
  if (params.pageNumbers.length > MAX_MISTRAL_OCR_PAGES) {
    throw new Error("Mistral OCR page selection exceeds the 1000-page limit");
  }
  if (!Number.isFinite(params.timeoutMs) || params.timeoutMs <= 0) {
    throw new Error("Mistral OCR requires a finite positive timeout");
  }
  if (params.request?.proxy || params.request?.tls || params.request?.allowPrivateNetwork) {
    throw new Error(
      "Mistral OCR requires a direct connection without proxy, TLS or private network overrides",
    );
  }
  const deadline = createProviderOperationDeadline({
    timeoutMs: params.timeoutMs,
    label: "Mistral OCR",
  });
  const resolveTimeoutMs = createProviderOperationTimeoutResolver({
    deadline,
    defaultTimeoutMs: params.timeoutMs,
  });
  const fetchFn = params.fetchFn ?? fetch;
  const { baseUrl, allowPrivateNetwork, headers, dispatcherPolicy } =
    resolveProviderHttpRequestConfig({
      baseUrl: params.baseUrl,
      defaultBaseUrl: DEFAULT_MISTRAL_API_BASE_URL,
      headers: params.headers,
      request: params.request,
      defaultHeaders: {
        ...(params.auth?.kind !== "none"
          ? {
              Authorization: `Bearer ${params.auth?.kind === "api-key" ? params.auth.apiKey : params.apiKey}`,
            }
          : {}),
        "Content-Type": "application/json",
      },
      provider: "mistral",
      api: "mistral-ocr",
      capability: "other",
      transport: "media-understanding",
    });
  if (baseUrl !== DEFAULT_MISTRAL_API_BASE_URL) {
    throw new Error("Mistral OCR requires the provider-owned https://api.mistral.ai/v1 endpoint");
  }
  const pageNumbers = params.pageNumbers.map((page) => {
    if (
      !Number.isSafeInteger(page) ||
      page < 1 ||
      page > MAX_MISTRAL_OCR_PAGES ||
      (params.documentPageCount !== undefined && page > params.documentPageCount)
    ) {
      throw new Error(`Invalid Mistral OCR page number: ${page}`);
    }
    return page - 1;
  });
  if (new Set(pageNumbers).size !== pageNumbers.length) {
    throw new Error("Mistral OCR page selection contains duplicate pages");
  }
  params.signal?.throwIfAborted();
  const body = {
    model,
    document: {
      type: "document_url",
      document_url: `data:${params.mime};base64,${params.buffer.toString("base64")}`,
      document_name: params.fileName,
    },
    include_image_base64: true,
    include_blocks: params.includeBlocks ?? true,
    confidence_scores_granularity: params.confidenceScoresGranularity ?? "block",
    table_format: params.tableFormat ?? "markdown",
    extract_header: true,
    extract_footer: true,
    pages: pageNumbers.toSorted((left, right) => left - right),
  };
  const payload = await executeProviderOperationWithRetry({
    provider: "mistral",
    stage: "create",
    signal: params.signal,
    retry: {
      attempts: 2,
      baseDelayMs: MISTRAL_OCR_RETRY_DELAY_MS,
      maxDelayMs: MISTRAL_OCR_RETRY_DELAY_MS,
      // A rejected 429 can be retried; ambiguous paid POST failures cannot.
      shouldRetry: ({ error }) =>
        error instanceof ProviderHttpError &&
        error.status === 429 &&
        !MISTRAL_OCR_ALLOWANCE_ERROR_RE.test(
          `${error.code} ${error.errorType} ${error.message} ${error.errorBody}`,
        ) &&
        (error.retryAfterMs ?? 0) <= MISTRAL_OCR_RETRY_DELAY_MS &&
        resolveTimeoutMs() > MISTRAL_OCR_RETRY_DELAY_MS,
    },
    operation: async () => {
      const { response, release } = await postJsonRequest({
        url: `${baseUrl}/ocr`,
        headers,
        body,
        timeoutMs: resolveTimeoutMs(),
        ...(params.signal ? { signal: params.signal } : {}),
        fetchFn,
        allowPrivateNetwork,
        dispatcherPolicy,
        auditContext: "mistral ocr",
      });
      try {
        if (!response.ok) {
          const error = await createProviderHttpError(response, "Mistral OCR failed", {
            requestHeaders: headers,
            signal: params.signal,
            bodyTimeoutMs: resolveTimeoutMs,
          });
          if (
            error.status === 402 ||
            MISTRAL_OCR_ALLOWANCE_ERROR_RE.test(
              `${error.code} ${error.errorType} ${error.message} ${error.errorBody}`,
            )
          ) {
            error.message =
              "Mistral OCR allowance or billing limit blocked the request. Verify the existing API workspace allowance and pay-as-you-go setting before retrying. No fallback was attempted.";
          }
          throw error;
        }
        return await readProviderJsonObjectResponse(response, "Mistral OCR failed", {
          requestHeaders: headers,
          maxBytes: MAX_MISTRAL_OCR_RESPONSE_BYTES,
          signal: params.signal,
          timeoutMs: resolveTimeoutMs,
        });
      } finally {
        await release();
      }
    },
  });
  return await parseMistralOcrResponse(payload, {
    model,
    pageNumbers,
    maxPages: MAX_MISTRAL_OCR_PAGES,
    signal: params.signal,
    resolveTimeoutMs,
  });
}

export const mistralMediaUnderstandingProvider: MediaUnderstandingProvider = {
  id: "mistral",
  capabilities: ["audio"],
  defaultModels: { audio: DEFAULT_MISTRAL_AUDIO_MODEL },
  autoPriority: { audio: 50 },
  documentExtractionModels: { pdf: DEFAULT_MISTRAL_OCR_MODEL },
  documentExtractionLimits: {
    pdf: { maxPages: MAX_MISTRAL_OCR_PAGES, maxBytes: MAX_MISTRAL_OCR_FILE_BYTES },
  },
  transcribeAudio: async (req) =>
    await transcribeOpenAiCompatibleAudio({
      ...req,
      baseUrl: req.baseUrl ?? DEFAULT_MISTRAL_API_BASE_URL,
      defaultBaseUrl: DEFAULT_MISTRAL_API_BASE_URL,
      defaultModel: DEFAULT_MISTRAL_AUDIO_MODEL,
    }),
  extractDocumentText: extractMistralDocumentText,
};
