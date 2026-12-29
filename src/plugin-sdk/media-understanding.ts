export type {
  AudioTranscriptionResult,
  ImageDescriptionResult,
  ImagesDescriptionInput,
  ImagesDescriptionResult,
  StructuredExtractionImageInput,
  StructuredExtractionInput,
  StructuredExtractionResult,
  StructuredExtractionTextInput,
  VideoDescriptionResult,
} from "../../packages/media-understanding-common/src/types.js";
export type {
  AudioTranscriptionConfigContext,
  ImageDescriptionRequest,
  ImagesDescriptionRequest,
  MediaUnderstandingProvider,
  MediaUnderstandingProviderAuthContext,
  StructuredExtractionRequest,
} from "../media-understanding/provider-types.js";
export type {
  AudioTranscriptionRequest,
  DocumentTextExtractionRequest,
  DocumentTextExtractionResult,
  MediaUnderstandingProviderAuthResult,
  MediaUnderstandingProviderRequestAuth,
  MediaUnderstandingProviderSyntheticAuthResult,
  VideoDescriptionRequest,
} from "../media-understanding/types.js";

export {
  describeImageWithModel,
  describeImageWithModelPayloadTransform,
  describeImagesWithModel,
  describeImagesWithModelPayloadTransform,
} from "../media-understanding/image-runtime.js";
export {
  buildOpenAiCompatibleVideoRequestBody,
  coerceOpenAiCompatibleVideoText,
  describeOpenAiCompatibleVideo,
  resolveMediaUnderstandingString,
  type OpenAiCompatibleVideoPayload,
} from "../media-understanding/openai-compatible-video.ts";
export { transcribeOpenAiCompatibleAudio } from "../media-understanding/openai-compatible-audio.js";

/** Decode a raster under host image limits without changing the provider's original bytes. */
export async function validateImageBuffer(buffer: Buffer, signal?: AbortSignal): Promise<void> {
  signal?.throwIfAborted();
  const images = await import("../media/image-ops.js");
  return images.validateRasterBuffer(buffer, signal);
}
