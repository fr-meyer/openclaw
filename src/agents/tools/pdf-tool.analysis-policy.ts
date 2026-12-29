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

const DIRECT_ANALYSIS_ROUTE_ERROR =
  "Provider PDF extraction requires a direct Mistral, OpenAI, or Anthropic analysis model at its canonical vendor endpoint. Google routes and unknown proxy routing, including LiteLLM, are blocked because their upstream fallback cannot be verified.";

type DirectAnalysisRoute = {
  modelFamily: RegExp;
  baseUrl: string;
  apis: readonly string[];
};

const DIRECT_ANALYSIS_ROUTES: ReadonlyMap<string, DirectAnalysisRoute> = new Map([
  [
    "mistral",
    {
      modelFamily: /^(?:mistral|ministral|pixtral|magistral|codestral|devstral)-/,
      baseUrl: "https://api.mistral.ai/v1",
      apis: ["openai-completions"],
    },
  ],
  [
    "openai",
    {
      modelFamily: /^(?:gpt-|o\d(?:-|$))/,
      baseUrl: "https://api.openai.com/v1",
      apis: ["openai-completions", "openai-responses"],
    },
  ],
  [
    "anthropic",
    {
      modelFamily: /^claude-/,
      baseUrl: "https://api.anthropic.com",
      apis: ["anthropic-messages"],
    },
  ],
]);

const EXCLUDED_ANALYSIS_IDENTITY =
  /google|gemini|(?:^|[-_/])(?:ocr|embed(?:ding)?|image|tts|transcri(?:be|ption))(?:$|[-_/])/i;

function directAnalysisRoute(candidate: ModelCandidate, displayName?: string) {
  const route = DIRECT_ANALYSIS_ROUTES.get(normalizeProviderId(candidate.provider));
  if (
    !route?.modelFamily.test(candidate.model) ||
    EXCLUDED_ANALYSIS_IDENTITY.test(candidate.model) ||
    (displayName && EXCLUDED_ANALYSIS_IDENTITY.test(displayName))
  ) {
    return undefined;
  }
  return route;
}

type PdfAnalysisModelRoute = {
  provider: string;
  id: string;
  name?: string;
  api?: string;
  baseUrl?: string;
  input?: readonly string[];
};

export function assertDirectPdfAnalysisPrimary(config?: OpenClawConfig): void {
  if (!resolveAgentModelPrimaryValue(config?.agents?.defaults?.pdfModel)?.trim()) {
    throw new ToolInputError(
      "Provider PDF extraction requires an explicit agents.defaults.pdfModel.primary. Select a direct analysis model and remove unverified fallbacks.",
    );
  }
}

export function assertDirectPdfAnalysisCandidates(candidates: readonly ModelCandidate[]): void {
  if (candidates.length === 0 || candidates.some((candidate) => !directAnalysisRoute(candidate))) {
    throw new ToolInputError(DIRECT_ANALYSIS_ROUTE_ERROR);
  }
}

export function assertDirectPdfAnalysisModel(params: {
  candidate: ModelCandidate;
  model: PdfAnalysisModelRoute;
  requiresImages?: boolean;
  request?: Pick<ModelProviderRequestTransportOverrides, "proxy" | "tls">;
}): void {
  const route = directAnalysisRoute(params.candidate, params.model.name);
  if (
    !route ||
    normalizeProviderId(params.model.provider) !== normalizeProviderId(params.candidate.provider) ||
    params.model.id !== params.candidate.model ||
    !route.apis.includes(params.model.api ?? "") ||
    params.model.baseUrl !== route.baseUrl ||
    params.request?.proxy ||
    params.request?.tls
  ) {
    throw new ToolInputError(DIRECT_ANALYSIS_ROUTE_ERROR);
  }
  if (params.requiresImages && !params.model.input?.includes("image")) {
    throw new ToolInputError(
      "PDF extraction produced images, but the analysis model does not advertise image input. Configure vision input before analyzing this PDF; image evidence cannot be dropped.",
    );
  }
}

export function resolveDirectPdfAnalysisCandidates(params: {
  cfg: OpenClawConfig;
  modelOverride?: string;
  manifestPlugins: PreparedModelRuntimeSnapshot["metadataSnapshot"];
}): ModelCandidate[] {
  assertDirectPdfAnalysisPrimary(params.cfg);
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
    assertDirectPdfAnalysisCandidates(resolved);
    for (const candidate of resolved) {
      candidates.set(`${candidate.provider}/${candidate.model}`, candidate);
    }
  }
  return [...candidates.values()];
}
