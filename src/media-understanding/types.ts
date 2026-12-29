import type { ImagesDescriptionInput } from "../../packages/media-understanding-common/src/types.js";
import type { ModelProviderRequestTransportOverrides } from "../agents/provider-request-config.types.js";

export type {
  MediaAttachment,
  MediaUnderstandingCapability,
  MediaUnderstandingCapabilityRegistry,
} from "../../packages/media-understanding-common/src/types.js";

export type MediaUnderstandingProviderRequestAuth =
  | { kind: "api-key"; apiKey: string; source?: string }
  | { kind: "none"; source: string };

export type AudioTranscriptionRequest = MediaUnderstandingProviderRequest & {
  language?: string;
  query?: Record<string, string | number | boolean | string[]>;
};

type MediaUnderstandingProviderRequest = ImagesDescriptionInput & {
  /** Compatibility field for existing providers; prefer auth.kind/apiKey. */
  apiKey: string;
  auth?: MediaUnderstandingProviderRequestAuth;
  baseUrl?: string;
  headers?: Record<string, string>;
  request?: ModelProviderRequestTransportOverrides;
  model?: string;
  prompt?: string;
  timeoutMs: number;
  signal?: AbortSignal;
  fetchFn?: typeof fetch;
};

export type DocumentTextExtractionConfidenceScore = {
  text: string;
  confidence: number;
  startIndex: number;
};

export type DocumentTextExtractionBlockConfidenceScores = {
  averageContentConfidenceScore?: number | null;
  minimumContentConfidenceScore?: number | null;
  blockTypeConfidenceScore?: number | null;
};

export type DocumentTextExtractionPageConfidenceScores = {
  wordConfidenceScores?: DocumentTextExtractionConfidenceScore[];
  averagePageConfidenceScore: number;
  minimumPageConfidenceScore: number;
};

export type DocumentTextExtractionBlock = {
  type: string;
  content?: string;
  tableId?: string | null;
  imageId?: string;
  topLeftX?: number;
  topLeftY?: number;
  bottomRightX?: number;
  bottomRightY?: number;
  confidenceScores?: DocumentTextExtractionBlockConfidenceScores | null;
};

export type DocumentTextExtractionImage = {
  id: string;
  topLeftX?: number | null;
  topLeftY?: number | null;
  bottomRightX?: number | null;
  bottomRightY?: number | null;
  imageAnnotation?: string | null;
  /** Canonical base64 raster payload for downstream vision, bounded by the provider. */
  imageBase64?: string;
  /** MIME type verified against the raster payload signature. */
  imageMimeType?: "image/png" | "image/jpeg" | "image/webp";
};

export type DocumentTextExtractionTable = {
  id: string;
  content: string;
  format: string;
  wordConfidenceScores?: DocumentTextExtractionConfidenceScore[] | null;
};

export type DocumentTextExtractionPageDimensions = {
  dpi: number;
  height: number;
  width: number;
};

export type DocumentTextExtractionPage = {
  /** Zero-based page index reported by the provider. */
  index: number;
  markdown: string;
  header?: string | null;
  footer?: string | null;
  /** Extracted image metadata and optional bounded raster payloads. */
  images?: DocumentTextExtractionImage[];
  tables?: DocumentTextExtractionTable[];
  hyperlinks?: string[];
  dimensions?: DocumentTextExtractionPageDimensions | null;
  blocks?: DocumentTextExtractionBlock[] | null;
  confidenceScores?: DocumentTextExtractionPageConfidenceScores | null;
};

export type DocumentTextExtractionRequest = Omit<MediaUnderstandingProviderRequest, "prompt"> & {
  mime: string;
  /** One-based page numbers from the PDF tool. */
  pageNumbers?: number[];
  /** Full-document page count verified by the caller before selecting pages. */
  documentPageCount?: number;
  includeBlocks?: boolean;
  confidenceScoresGranularity?: "page" | "block" | "word";
  tableFormat?: "markdown" | "html";
};

export type DocumentTextExtractionResult = {
  text: string;
  model?: string;
  documentAnnotation?: string | null;
  pages: DocumentTextExtractionPage[];
  usage?: {
    pagesProcessed?: number;
    documentSizeBytes?: number | null;
  };
};

export type VideoDescriptionRequest = MediaUnderstandingProviderRequest;

export type MediaUnderstandingProviderAuthResult =
  | { kind: "none"; source: string }
  | { kind: "api-key"; apiKey: string; source: string; mode?: "api-key" };

export type MediaUnderstandingProviderSyntheticAuthResult = {
  apiKey: string;
  source: string;
  mode: "api-key";
};
