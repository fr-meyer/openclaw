import { normalizeProviderId } from "@openclaw/model-catalog-core/provider-id";
import {
  resolveAgentModelPrimaryValue,
  resolveAgentModelFallbackValues,
} from "../../config/model-input.js";
import type { OpenClawConfig } from "../../config/types.openclaw.js";
import { resolveImageFallbackCandidates } from "../model-fallback-candidates.js";
import type { ModelCandidate } from "../model-fallback.types.js";
import type { PreparedModelRuntimeSnapshot } from "../prepared-model-runtime.js";
import type { ModelProviderRequestTransportOverrides } from "../provider-request-config.types.js";
import { ToolInputError } from "../tool-input-error.js";

const MISTRAL_ANALYSIS_ROUTE_ERROR =
  "Mistral OCR analysis requires a direct Mistral, OpenAI, or Anthropic analysis model at its canonical vendor endpoint. Google routes and unknown proxy routing, including LiteLLM, are blocked because their upstream fallback cannot be verified.";

const DIRECT_ANALYSIS_ROUTES = {
  mistral: {
    modelId: /^(?:mistral|ministral|pixtral|magistral|codestral|devstral)-/,
    baseUrl: "https://api.mistral.ai/v1",
    apis: ["openai-completions"],
  },
  openai: {
    modelId: /^(?:gpt-|o\d(?:-|$))/,
    baseUrl: "https://api.openai.com/v1",
    apis: ["openai-completions", "openai-responses"],
  },
  anthropic: {
    modelId: /^claude-/,
    baseUrl: "https://api.anthropic.com",
    apis: ["anthropic-messages"],
  },
};
const NON_ANALYSIS_MODEL_ID =
  /google|gemini|(?:^|[-_/])(?:ocr|embed(?:ding)?|image|tts|transcri(?:be|ption))(?:$|[-_/])/i;

function directAnalysisRoute(candidate: ModelCandidate) {
  const provider = normalizeProviderId(candidate.provider);
  if (provider !== "mistral" && provider !== "openai" && provider !== "anthropic") {
    return undefined;
  }
  const route = DIRECT_ANALYSIS_ROUTES[provider];
  return route.modelId.test(candidate.model) && !NON_ANALYSIS_MODEL_ID.test(candidate.model)
    ? route
    : undefined;
}

type PdfAnalysisModelRoute = {
  provider: string;
  id: string;
  name?: string;
  api?: string;
  baseUrl?: string;
  input?: readonly string[];
};

export function assertMistralPdfAnalysisPrimary(config?: OpenClawConfig): void {
  if (!resolveAgentModelPrimaryValue(config?.agents?.defaults?.pdfModel)?.trim()) {
    throw new ToolInputError(
      "Mistral OCR requires an explicit agents.defaults.pdfModel.primary. Set mistral/mistral-medium-3-5 and remove unverified analysis fallbacks.",
    );
  }
}

export function assertMistralPdfAnalysisCandidates(candidates: readonly ModelCandidate[]): void {
  if (candidates.length === 0 || candidates.some((candidate) => !directAnalysisRoute(candidate))) {
    throw new ToolInputError(MISTRAL_ANALYSIS_ROUTE_ERROR);
  }
}

export function assertMistralPdfAnalysisModel(params: {
  candidate: ModelCandidate;
  model: PdfAnalysisModelRoute;
  requiresImages?: boolean;
  request?: Pick<ModelProviderRequestTransportOverrides, "proxy" | "tls">;
}): void {
  const route = directAnalysisRoute(params.candidate);
  if (
    !route ||
    normalizeProviderId(params.model.provider) !== normalizeProviderId(params.candidate.provider) ||
    params.model.id !== params.candidate.model ||
    !route.apis.includes(params.model.api ?? "") ||
    params.model.baseUrl !== route.baseUrl ||
    /google|gemini/i.test(params.model.name ?? "") ||
    params.request?.proxy ||
    params.request?.tls
  ) {
    throw new ToolInputError(MISTRAL_ANALYSIS_ROUTE_ERROR);
  }
  if (params.requiresImages && !params.model.input?.includes("image")) {
    throw new ToolInputError(
      "Mistral OCR extracted images, but the analysis model does not advertise image input. Configure vision input before analyzing this PDF; image evidence cannot be dropped.",
    );
  }
}

export function resolveMistralPdfAnalysisCandidates(params: {
  cfg: OpenClawConfig;
  modelOverride?: string;
  manifestPlugins: PreparedModelRuntimeSnapshot["metadataSnapshot"];
}): ModelCandidate[] {
  assertMistralPdfAnalysisPrimary(params.cfg);
  const modelConfig = params.cfg.agents?.defaults?.imageModel;
  const primary = resolveAgentModelPrimaryValue(modelConfig);
  const fallbacks = resolveAgentModelFallbackValues(modelConfig);
  const cfg = {
    ...params.cfg,
    agents: {
      ...params.cfg.agents,
      defaults: { ...params.cfg.agents?.defaults, imageModel: { primary, fallbacks: [] } },
    },
  };
  const candidates = new Map<string, ModelCandidate>();
  for (const ref of [primary, ...fallbacks, params.modelOverride]) {
    if (!ref) {
      continue;
    }
    const resolved = resolveImageFallbackCandidates({
      cfg,
      manifestPlugins: params.manifestPlugins,
      modelOverride: ref,
    });
    assertMistralPdfAnalysisCandidates(resolved);
    for (const candidate of resolved) {
      candidates.set(`${candidate.provider}/${candidate.model}`, candidate);
    }
  }
  return [...candidates.values()];
}
