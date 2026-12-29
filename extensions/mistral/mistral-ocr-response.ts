// Private Mistral OCR response translation and validation.
import { canonicalizeBase64 } from "openclaw/plugin-sdk/blob-runtime";
import type { DocumentTextExtractionResult } from "openclaw/plugin-sdk/media-understanding";

type DocumentTextExtractionPage = DocumentTextExtractionResult["pages"][number];
type DocumentTextExtractionBlock = NonNullable<DocumentTextExtractionPage["blocks"]>[number];
type DocumentTextExtractionBlockConfidenceScores = NonNullable<
  DocumentTextExtractionBlock["confidenceScores"]
>;
type DocumentTextExtractionPageConfidenceScores = NonNullable<
  DocumentTextExtractionPage["confidenceScores"]
>;
type DocumentTextExtractionConfidenceScore = NonNullable<
  DocumentTextExtractionPageConfidenceScores["wordConfidenceScores"]
>[number];
type DocumentTextExtractionImage = NonNullable<DocumentTextExtractionPage["images"]>[number];
type DocumentTextExtractionTable = NonNullable<DocumentTextExtractionPage["tables"]>[number];
type DocumentTextExtractionPageDimensions = NonNullable<DocumentTextExtractionPage["dimensions"]>;

const MAX_MISTRAL_OCR_IMAGE_BYTES = 8 * 1024 * 1024;

const INVALID = Symbol("invalid-mistral-ocr-field");
const KNOWN_MISTRAL_OCR_BLOCK_TYPES = new Set([
  "aside_text",
  "caption",
  "code",
  "equation",
  "footer",
  "header",
  "image",
  "list",
  "references",
  "signature",
  "table",
  "text",
  "title",
]);

type MistralOcrBlock = {
  type?: unknown;
  content?: unknown;
  table_id?: unknown;
  image_id?: unknown;
  top_left_x?: unknown;
  top_left_y?: unknown;
  bottom_right_x?: unknown;
  bottom_right_y?: unknown;
  confidence_scores?: unknown;
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function asFiniteNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

function asConfidenceNumber(value: unknown): number | undefined {
  const parsed = asFiniteNumber(value);
  return parsed !== undefined && parsed >= 0 && parsed <= 1 ? parsed : undefined;
}

function asSafeInteger(value: unknown): number | undefined {
  return typeof value === "number" && Number.isSafeInteger(value) ? value : undefined;
}

function asNonNegativeInteger(value: unknown): number | undefined {
  const parsed = asSafeInteger(value);
  return parsed !== undefined && parsed >= 0 ? parsed : undefined;
}

function parseNullableInteger(value: unknown): number | null | typeof INVALID {
  if (value === null) {
    return null;
  }
  return asSafeInteger(value) ?? INVALID;
}

function parseOptionalInteger(value: unknown): number | undefined | typeof INVALID {
  return value === undefined ? undefined : (asSafeInteger(value) ?? INVALID);
}

function parseOptionalNullableString(value: unknown): string | null | undefined | typeof INVALID {
  return value === undefined || value === null || typeof value === "string" ? value : INVALID;
}

function parseConfidenceScore(value: unknown): DocumentTextExtractionConfidenceScore | null {
  if (!isRecord(value)) {
    return null;
  }
  const confidence = asConfidenceNumber(value.confidence);
  const startIndex = asNonNegativeInteger(value.start_index);
  if (
    typeof value.text !== "string" ||
    !value.text.trim() ||
    confidence === undefined ||
    startIndex === undefined
  ) {
    return null;
  }
  return { text: value.text, confidence, startIndex };
}

function parseWordConfidenceScores(
  value: unknown,
): DocumentTextExtractionConfidenceScore[] | null | undefined | typeof INVALID {
  if (value === undefined) {
    return undefined;
  }
  if (value === null) {
    return null;
  }
  if (!Array.isArray(value)) {
    return INVALID;
  }
  const scores: DocumentTextExtractionConfidenceScore[] = [];
  for (const raw of value) {
    const score = parseConfidenceScore(raw);
    if (!score) {
      return INVALID;
    }
    scores.push(score);
  }
  return scores;
}

function parseBlockConfidenceScores(
  value: unknown,
): DocumentTextExtractionBlockConfidenceScores | null | undefined | typeof INVALID {
  if (value === undefined) {
    return undefined;
  }
  if (value === null) {
    return null;
  }
  if (!isRecord(value)) {
    return INVALID;
  }
  const scores: DocumentTextExtractionBlockConfidenceScores = {};
  for (const [source, target] of [
    ["average_content_confidence_score", "averageContentConfidenceScore"],
    ["minimum_content_confidence_score", "minimumContentConfidenceScore"],
    ["block_type_confidence_score", "blockTypeConfidenceScore"],
  ] as const) {
    const raw = value[source];
    if (raw === undefined) {
      continue;
    }
    if (raw !== null && asConfidenceNumber(raw) === undefined) {
      return INVALID;
    }
    // SAFETY: the guard above accepts only null or a finite confidence number in [0, 1].
    scores[target] = raw as number | null;
  }
  return scores;
}

function parsePageConfidenceScores(
  value: unknown,
): DocumentTextExtractionPageConfidenceScores | null | undefined | typeof INVALID {
  if (value === undefined) {
    return undefined;
  }
  if (value === null) {
    return null;
  }
  if (!isRecord(value)) {
    return INVALID;
  }
  const averagePageConfidenceScore = asConfidenceNumber(value.average_page_confidence_score);
  const minimumPageConfidenceScore = asConfidenceNumber(value.minimum_page_confidence_score);
  // The page result uses an omitted list for unknown word scores. Preserve explicit arrays.
  const wordConfidenceScores = parseWordConfidenceScores(value.word_confidence_scores) ?? undefined;
  if (
    averagePageConfidenceScore === undefined ||
    minimumPageConfidenceScore === undefined ||
    wordConfidenceScores === INVALID
  ) {
    return INVALID;
  }
  return {
    averagePageConfidenceScore,
    minimumPageConfidenceScore,
    ...(wordConfidenceScores !== undefined ? { wordConfidenceScores } : {}),
  };
}

async function parseImage(
  value: unknown,
  imageBudget: { remainingBytes: number },
  validateImage: (buffer: Buffer) => Promise<void>,
): Promise<DocumentTextExtractionImage | null> {
  if (!isRecord(value)) {
    return null;
  }
  const id = typeof value.id === "string" && value.id.trim() ? value.id : undefined;
  const topLeftX = parseNullableInteger(value.top_left_x);
  const topLeftY = parseNullableInteger(value.top_left_y);
  const bottomRightX = parseNullableInteger(value.bottom_right_x);
  const bottomRightY = parseNullableInteger(value.bottom_right_y);
  const imageBase64 = parseOptionalNullableString(value.image_base64);
  const imageAnnotation = parseOptionalNullableString(value.image_annotation);
  if (
    !id ||
    topLeftX === INVALID ||
    topLeftY === INVALID ||
    bottomRightX === INVALID ||
    bottomRightY === INVALID ||
    imageBase64 === INVALID ||
    imageAnnotation === INVALID
  ) {
    return null;
  }
  const coordinates = [topLeftX, topLeftY, bottomRightX, bottomRightY];
  if (
    coordinates.some((coordinate) => typeof coordinate === "number" && coordinate < 0) ||
    (typeof topLeftX === "number" && typeof bottomRightX === "number" && topLeftX > bottomRightX) ||
    (typeof topLeftY === "number" && typeof bottomRightY === "number" && topLeftY > bottomRightY)
  ) {
    return null;
  }
  let payload: Pick<DocumentTextExtractionImage, "imageBase64" | "imageMimeType"> | undefined;
  if (typeof imageBase64 === "string") {
    const dataUrl = /^data:([^;,]+);base64,([\s\S]*)$/i.exec(imageBase64.trim());
    const rawBase64 = dataUrl?.[2] ?? imageBase64;
    const declaredMime = dataUrl?.[1]?.toLowerCase();
    const base64 = canonicalizeBase64(rawBase64);
    if (!base64) {
      return null;
    }
    const byteLength =
      (base64.length * 3) / 4 - (base64.endsWith("==") ? 2 : base64.endsWith("=") ? 1 : 0);
    if (byteLength > imageBudget.remainingBytes) {
      throw new Error(
        "Mistral OCR extracted images exceed the 8 MB aggregate limit; select fewer pages",
      );
    }
    const bytes = Buffer.from(base64, "base64");
    // Only raster payloads with matching signatures can enter downstream vision.
    const mime = bytes.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]))
      ? "image/png"
      : bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff
        ? "image/jpeg"
        : bytes.length >= 12 &&
            bytes.toString("ascii", 0, 4) === "RIFF" &&
            bytes.toString("ascii", 8, 12) === "WEBP"
          ? "image/webp"
          : undefined;
    if (!mime || (dataUrl && declaredMime !== mime)) {
      return null;
    }
    await validateImage(bytes);
    imageBudget.remainingBytes -= byteLength;
    payload = { imageBase64: base64, imageMimeType: mime };
  }
  return {
    id: id.trim(),
    topLeftX,
    topLeftY,
    bottomRightX,
    bottomRightY,
    ...(imageAnnotation !== undefined ? { imageAnnotation } : {}),
    ...payload,
  };
}

function parseBlock(value: unknown): DocumentTextExtractionBlock | null {
  if (!isRecord(value)) {
    return null;
  }
  // SAFETY: the record guard permits property reads; every unknown block field is validated below.
  const block = value as MistralOcrBlock;
  const type = typeof block.type === "string" ? block.type.trim() : "";
  if (!type) {
    return null;
  }
  const content = block.content === undefined ? undefined : block.content;
  const rawTableId = parseOptionalNullableString(block.table_id);
  const tableId = typeof rawTableId === "string" ? rawTableId.trim() : rawTableId;
  const imageId = block.image_id === undefined ? undefined : block.image_id;
  const trimmedImageId = typeof imageId === "string" ? imageId.trim() : imageId;
  const topLeftX = parseOptionalInteger(block.top_left_x);
  const topLeftY = parseOptionalInteger(block.top_left_y);
  const bottomRightX = parseOptionalInteger(block.bottom_right_x);
  const bottomRightY = parseOptionalInteger(block.bottom_right_y);
  const confidenceScores = parseBlockConfidenceScores(block.confidence_scores);
  const knownType = KNOWN_MISTRAL_OCR_BLOCK_TYPES.has(type);
  const requiresNonEmptyContent = knownType && type !== "image" && type !== "signature";
  if (
    confidenceScores === INVALID ||
    (content !== undefined && typeof content !== "string") ||
    tableId === INVALID ||
    (imageId !== undefined && typeof imageId !== "string") ||
    topLeftX === INVALID ||
    topLeftY === INVALID ||
    bottomRightX === INVALID ||
    bottomRightY === INVALID ||
    (knownType &&
      (typeof content !== "string" ||
        topLeftX === undefined ||
        topLeftY === undefined ||
        bottomRightX === undefined ||
        bottomRightY === undefined)) ||
    (requiresNonEmptyContent && typeof content === "string" && !content.trim()) ||
    [topLeftX, topLeftY, bottomRightX, bottomRightY].some(
      (coordinate) => typeof coordinate === "number" && coordinate < 0,
    ) ||
    (topLeftX !== undefined && bottomRightX !== undefined && topLeftX > bottomRightX) ||
    (topLeftY !== undefined && bottomRightY !== undefined && topLeftY > bottomRightY) ||
    (typeof tableId === "string" && !tableId) ||
    (typeof trimmedImageId === "string" && !trimmedImageId) ||
    (type === "image" && typeof trimmedImageId !== "string")
  ) {
    return null;
  }
  return {
    type,
    ...(typeof content === "string" ? { content } : {}),
    ...(tableId !== undefined ? { tableId } : {}),
    ...(typeof trimmedImageId === "string" && trimmedImageId ? { imageId: trimmedImageId } : {}),
    ...(topLeftX !== undefined ? { topLeftX } : {}),
    ...(topLeftY !== undefined ? { topLeftY } : {}),
    ...(bottomRightX !== undefined ? { bottomRightX } : {}),
    ...(bottomRightY !== undefined ? { bottomRightY } : {}),
    ...(confidenceScores !== undefined ? { confidenceScores } : {}),
  };
}

function parseTable(value: unknown): DocumentTextExtractionTable | null {
  if (!isRecord(value)) {
    return null;
  }
  const wordConfidenceScores = parseWordConfidenceScores(value.word_confidence_scores);
  const id = typeof value.id === "string" ? value.id.trim() : "";
  const format = typeof value.format === "string" ? value.format.trim() : "";
  if (
    !id ||
    typeof value.content !== "string" ||
    !value.content.trim() ||
    !format ||
    wordConfidenceScores === INVALID
  ) {
    return null;
  }
  return {
    id,
    content: value.content,
    format,
    ...(wordConfidenceScores !== undefined ? { wordConfidenceScores } : {}),
  };
}

function parsePageDimensions(
  value: unknown,
): DocumentTextExtractionPageDimensions | null | typeof INVALID {
  if (value === null) {
    return null;
  }
  if (!isRecord(value)) {
    return INVALID;
  }
  const dpi = asSafeInteger(value.dpi);
  const height = asSafeInteger(value.height);
  const width = asSafeInteger(value.width);
  return dpi === undefined ||
    dpi <= 0 ||
    height === undefined ||
    height <= 0 ||
    width === undefined ||
    width <= 0
    ? INVALID
    : { dpi, height, width };
}

export async function parseMistralOcrResponse(
  payload: Record<string, unknown>,
  params: {
    model: string;
    pageNumbers: number[];
    maxPages: number;
    signal?: AbortSignal;
    resolveTimeoutMs: () => number;
  },
): Promise<DocumentTextExtractionResult> {
  const { model, pageNumbers, resolveTimeoutMs } = params;
  params.signal?.throwIfAborted();
  if (!Array.isArray(payload.pages)) {
    throw new Error("Mistral OCR response missing pages");
  }
  if (payload.pages.length === 0) {
    throw new Error("Mistral OCR response contained no page text");
  }
  if (payload.pages.length > params.maxPages) {
    throw new Error("Mistral OCR response exceeds the 1000-page limit");
  }
  const imageBudget = { remainingBytes: MAX_MISTRAL_OCR_IMAGE_BYTES };
  let imageValidationSignal: AbortSignal | undefined;
  const validateImage = async (buffer: Buffer) => {
    params.signal?.throwIfAborted();
    const { validateImageBuffer } = await import("openclaw/plugin-sdk/media-understanding");
    if (!imageValidationSignal) {
      const timeoutSignal = AbortSignal.timeout(resolveTimeoutMs());
      imageValidationSignal = params.signal
        ? AbortSignal.any([params.signal, timeoutSignal])
        : timeoutSignal;
    }
    await validateImageBuffer(buffer, imageValidationSignal);
    imageValidationSignal.throwIfAborted();
    resolveTimeoutMs();
  };
  const pages: DocumentTextExtractionPage[] = [];
  for (const [position, raw] of payload.pages.entries()) {
    if (!isRecord(raw)) {
      throw new Error(`Mistral OCR returned an invalid page at position ${position}`);
    }
    const page = raw;
    const index = asSafeInteger(page.index);
    const dimensions = parsePageDimensions(page.dimensions);
    const confidenceScores = parsePageConfidenceScores(page.confidence_scores);
    const header = parseOptionalNullableString(page.header);
    const footer = parseOptionalNullableString(page.footer);
    const hyperlinks = Array.isArray(page.hyperlinks)
      ? page.hyperlinks.every((value) => typeof value === "string" && value.trim().length > 0)
        ? (page.hyperlinks as string[]) // SAFETY: the array/every guard validates every nonempty string.
        : INVALID
      : page.hyperlinks === undefined
        ? undefined
        : INVALID;
    if (
      index === undefined ||
      index < 0 ||
      typeof page.markdown !== "string" ||
      !Array.isArray(page.images) ||
      dimensions === INVALID ||
      confidenceScores === INVALID ||
      header === INVALID ||
      footer === INVALID ||
      (page.tables !== undefined && !Array.isArray(page.tables)) ||
      hyperlinks === INVALID ||
      (page.blocks !== undefined && page.blocks !== null && !Array.isArray(page.blocks))
    ) {
      throw new Error(`Mistral OCR returned an invalid page at position ${position}`);
    }
    const blocks =
      page.blocks === null
        ? null
        : Array.isArray(page.blocks)
          ? page.blocks.map((value, blockIndex) => {
              const block = parseBlock(value);
              if (!block) {
                throw new Error(
                  `Mistral OCR returned an invalid block at page position ${position}, block ${blockIndex}`,
                );
              }
              return block;
            })
          : undefined;
    const images: DocumentTextExtractionImage[] = [];
    for (const [imageIndex, value] of page.images.entries()) {
      const image = await parseImage(value, imageBudget, validateImage);
      if (!image) {
        throw new Error(
          `Mistral OCR returned an invalid image at page position ${position}, image ${imageIndex}`,
        );
      }
      images.push(image);
    }
    const tables = Array.isArray(page.tables)
      ? page.tables.map((value, tableIndex) => {
          const table = parseTable(value);
          if (!table) {
            throw new Error(
              `Mistral OCR returned an invalid table at page position ${position}, table ${tableIndex}`,
            );
          }
          return table;
        })
      : undefined;
    const parsedPage: DocumentTextExtractionPage = {
      index,
      markdown: page.markdown,
      ...(header !== undefined ? { header } : {}),
      ...(footer !== undefined ? { footer } : {}),
      images,
      ...(tables ? { tables } : {}),
      ...(hyperlinks !== undefined ? { hyperlinks } : {}),
      dimensions,
      ...(blocks !== undefined ? { blocks } : {}),
      ...(confidenceScores !== undefined ? { confidenceScores } : {}),
    };
    if (
      ![
        parsedPage.markdown,
        parsedPage.header,
        parsedPage.footer,
        ...(parsedPage.tables ?? []).map((table) => table.content),
      ].some((part) => typeof part === "string" && part.trim().length > 0) &&
      !parsedPage.images?.some((image) => image.imageBase64 && image.imageMimeType)
    ) {
      throw new Error(`Mistral OCR returned no page text at position ${position}`);
    }
    pages.push(parsedPage);
  }
  const seenPageIndexes = new Set<number>();
  const requestedPageIndexes = new Set(pageNumbers);
  for (const page of pages) {
    if (seenPageIndexes.has(page.index)) {
      throw new Error(`Mistral OCR returned duplicate page index ${page.index}`);
    }
    if (!requestedPageIndexes.has(page.index)) {
      throw new Error(`Mistral OCR returned unrequested page index ${page.index}`);
    }
    seenPageIndexes.add(page.index);
  }
  for (const requestedPageIndex of requestedPageIndexes) {
    if (!seenPageIndexes.has(requestedPageIndex)) {
      throw new Error(`Mistral OCR omitted requested page index ${requestedPageIndex}`);
    }
  }
  pages.sort((left, right) => left.index - right.index);
  const text = pages
    .map((page) => {
      const pageParts = [
        page.header ? `<!-- header -->\n${page.header}` : "",
        page.markdown,
        ...(page.tables ?? []).map(
          (table) => `<!-- table:${table.id} format:${table.format} -->\n${table.content}`,
        ),
        page.footer ? `<!-- footer -->\n${page.footer}` : "",
      ].filter(Boolean);
      return `<!-- page:${page.index + 1} -->\n${pageParts.join("\n\n")}`;
    })
    .join("\n\n")
    .trim();
  if (!text) {
    throw new Error("Mistral OCR response contained no page text");
  }
  const responseModel =
    typeof payload.model === "string" && payload.model.trim() ? payload.model.trim() : undefined;
  if (!responseModel) {
    throw new Error("Mistral OCR response missing model");
  }
  if (responseModel !== model && !/^mistral-ocr-4-1-(?:\d{4}|\d{8})$/.test(responseModel)) {
    throw new Error(`Mistral OCR response model does not match the requested ${model} pin`);
  }
  const documentAnnotation = parseOptionalNullableString(payload.document_annotation);
  if (documentAnnotation === INVALID) {
    throw new Error("Mistral OCR response contained invalid document annotation");
  }
  const usageInfo = isRecord(payload.usage_info) ? payload.usage_info : undefined;
  const pagesProcessed = asSafeInteger(usageInfo?.pages_processed);
  const documentSizeBytes =
    usageInfo?.doc_size_bytes === undefined
      ? undefined
      : usageInfo.doc_size_bytes === null
        ? null
        : asSafeInteger(usageInfo.doc_size_bytes);
  if (
    pagesProcessed === undefined ||
    pagesProcessed < 0 ||
    pagesProcessed !== pages.length ||
    (usageInfo?.doc_size_bytes !== undefined && documentSizeBytes === undefined) ||
    (typeof documentSizeBytes === "number" && documentSizeBytes < 0)
  ) {
    throw new Error("Mistral OCR response contained invalid usage info");
  }
  return {
    text,
    model: responseModel,
    ...(documentAnnotation !== undefined ? { documentAnnotation } : {}),
    pages,
    usage: {
      pagesProcessed,
      ...(documentSizeBytes !== undefined ? { documentSizeBytes } : {}),
    },
  };
}
