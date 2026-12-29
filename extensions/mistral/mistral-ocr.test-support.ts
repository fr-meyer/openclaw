// Narrow shared synthetic fixtures for Mistral OCR provider boundary tests.
import type { DocumentTextExtractionRequest } from "openclaw/plugin-sdk/media-understanding";
import { vi } from "vitest";
import { mistralMediaUnderstandingProvider } from "./media-understanding-provider.js";

export const OCR_MODEL = "mistral-ocr-4-1";
// Generated from four RGBA pixels; the JPEG and WebP fixtures encode the same 2x2 image.
export const PNG_BASE64 =
  "iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAYAAABytg0kAAAAFElEQVR4nGP4z8DwHwyBNBAw/AcAR8oI+ItOQ4UAAAAASUVORK5CYII=";
export const JPEG_BASE64 =
  "/9j/wAARCAACAAIDAREAAhEBAxEB/9sAQwAFAwQEBAMFBAQEBQUFBgcMCAcHBwcPCwsJDBEPEhIRDxERExYcFxMUGhURERghGBodHR8fHxMXIiQiHiQcHh8e/9sAQwEFBQUHBgcOCAgOHhQRFB4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4e/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwD2j4WaVpc/wx8Kzz6bZyyyaLZu7vApZmMKEkkjkn1r+aeP6k8NxXmdGi3GEcRWSS0SSqSSSS0SS0SWxrHJcuxaWIxGHhOc/elKUYtyb1bbau23q29Wz//Z";
export const WEBP_BASE64 =
  "UklGRpgAAABXRUJQVlA4TIwAAAAvAUAAEM1VICICHkgAAAAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAAAAA9EAgAAAADg/D0AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA5IFIAAAAAACcfwMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAI/E0AA==";
export const OCR_PAGE = { index: 0, markdown: "Hello", images: [], dimensions: null };
export const OCR_RESPONSE = {
  pages: [OCR_PAGE],
  model: OCR_MODEL,
  usage_info: { pages_processed: 1, doc_size_bytes: 3 },
};

export function requestBodyText(body: RequestInit["body"]): string {
  if (typeof body !== "string") {
    throw new Error("Expected a string request body");
  }
  return body;
}

export function abortReasonError(reason: unknown): Error {
  if (reason instanceof Error || reason instanceof DOMException) {
    return reason;
  }
  return new Error(typeof reason === "string" ? reason : "aborted");
}

export function extractOcr(
  fetchFn: typeof fetch,
  overrides: Partial<DocumentTextExtractionRequest> = {},
) {
  return mistralMediaUnderstandingProvider.extractDocumentText!({
    buffer: Buffer.from("pdf"),
    fileName: "doc.pdf",
    mime: "application/pdf",
    apiKey: "test-mistral-key",
    pageNumbers: [1],
    timeoutMs: 5000,
    fetchFn,
    ...overrides,
  });
}

export async function withFrozenClock(operation: () => Promise<void>): Promise<void> {
  // Immediate mock responses validate provider contracts independently of host I/O stalls.
  vi.useFakeTimers({ toFake: ["Date", "performance", "setTimeout", "clearTimeout"] });
  try {
    await operation();
  } finally {
    vi.useRealTimers();
  }
}
