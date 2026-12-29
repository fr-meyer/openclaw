import { describe, expect, it } from "vitest";
import type { OpenClawConfig } from "../../config/types.openclaw.js";
import { resolveImageFallbackCandidates } from "../model-fallback-candidates.js";
import {
  assertDirectPdfAnalysisCandidates,
  assertDirectPdfAnalysisModel,
  assertDirectPdfAnalysisPrimary,
} from "./pdf-tool.analysis-policy.js";

const directCandidate = { provider: "mistral", model: "mistral-medium-3-5" };
const directModel = {
  provider: "mistral",
  id: "mistral-medium-3-5",
  api: "openai-completions",
  baseUrl: "https://api.mistral.ai/v1",
  input: ["text", "image"],
};

describe("Direct PDF analysis admission", () => {
  it.each([
    undefined,
    {},
    { agents: { defaults: { imageModel: "mistral/mistral-medium-3-5" } } },
    { agents: { defaults: { model: "mistral/mistral-medium-3-5" } } },
    { agents: { defaults: { pdfModel: { fallbacks: ["mistral/mistral-medium-3-5"] } } } },
    { agents: { defaults: { pdfModel: { primary: " " } } } },
  ] satisfies Array<OpenClawConfig | undefined>)(
    "requires an explicit PDF primary instead of inherited selection: %j",
    (config) => {
      expect(() => assertDirectPdfAnalysisPrimary(config)).toThrow(
        "explicit agents.defaults.pdfModel.primary",
      );
    },
  );

  it.each(["mistral/mistral-medium-3-5", { primary: "mistral/mistral-medium-3-5" }])(
    "accepts an explicit PDF selection: %j",
    (pdfModel) => {
      expect(() =>
        assertDirectPdfAnalysisPrimary({ agents: { defaults: { pdfModel } } }),
      ).not.toThrow();
    },
  );

  it.each(
    [
      [],
      [{ provider: "google", model: "gemini-flash-lite-latest" }],
      [{ provider: "constructor", model: "gpt-5.4-mini" }],
      [{ provider: "__proto__", model: "gpt-5.4-mini" }],
      [directCandidate, { provider: "google-vertex", model: "gemini-flash-latest" }],
      [{ provider: "litellm", model: "mistral-medium-3.5" }],
      [{ provider: "openai", model: "mistral-medium-3-5" }],
      [{ provider: "mistral", model: "mistral-gemini" }],
      [{ provider: "mistral", model: "mistral-ocr-4-1" }],
      [{ provider: "mistral", model: "mistral-embed" }],
      [{ provider: "openai", model: "gpt-image-2" }],
    ].map((candidates) => ({ candidates })),
  )("rejects unverified routes anywhere in the chain: %j", ({ candidates }) => {
    expect(() => assertDirectPdfAnalysisCandidates(candidates)).toThrow("unknown proxy routing");
  });

  it.each([
    ["PDF Medium", [], undefined, true],
    ["Cheap PDF", [], undefined, false],
    ["PDF Medium", ["Cheap PDF"], undefined, false],
    ["PDF Medium", [], "Cheap PDF", false],
  ] as const)(
    "validates canonical providerless aliases and fallbacks: %s %j %s",
    (primary, fallbacks, modelOverride, allowed) => {
      const candidates = resolveImageFallbackCandidates({
        cfg: {
          agents: {
            defaults: {
              imageModel: { primary, fallbacks: [...fallbacks] },
              models: {
                "mistral/mistral-medium-3-5": { alias: "PDF Medium" },
                "google/gemini-flash-lite-latest": { alias: "Cheap PDF" },
              },
            },
          },
        },
        ...(modelOverride ? { modelOverride } : {}),
        manifestPlugins: [],
      });
      if (allowed) {
        expect(candidates).toEqual([expect.objectContaining(directCandidate)]);
        expect(() => assertDirectPdfAnalysisCandidates(candidates)).not.toThrow();
      } else {
        expect(candidates.some((candidate) => candidate.provider === "google")).toBe(true);
        expect(() => assertDirectPdfAnalysisCandidates(candidates)).toThrow("Google routes");
      }
    },
  );

  it("admits the exact direct route with image input", () => {
    expect(() =>
      assertDirectPdfAnalysisModel({
        candidate: directCandidate,
        model: directModel,
        requiresImages: true,
      }),
    ).not.toThrow();
  });

  it.each([
    {
      provider: "openai",
      id: "gpt-5.4-mini",
      api: "openai-completions",
      baseUrl: "https://api.openai.com/v1",
    },
    {
      provider: "openai",
      id: "o3",
      api: "openai-responses",
      baseUrl: "https://api.openai.com/v1",
    },
    {
      provider: "anthropic",
      id: "claude-opus-4-7",
      api: "anthropic-messages",
      baseUrl: "https://api.anthropic.com",
    },
  ])("preserves independent direct analysis providers: %j", (model) => {
    const candidate = { provider: model.provider, model: model.id };
    expect(() => assertDirectPdfAnalysisCandidates([directCandidate, candidate])).not.toThrow();
    expect(() =>
      assertDirectPdfAnalysisModel({ candidate, model: { ...model, input: ["text", "image"] } }),
    ).not.toThrow();
  });

  it.each([
    { provider: "google" },
    { provider: "litellm" },
    { id: "gemini-flash-lite-latest" },
    { id: "mistral-medium-3.5" },
    { name: "Gemini Flash" },
    { api: "google-generative-ai" },
    { api: "openai-responses" },
    { baseUrl: undefined },
    { baseUrl: "https://api.mistral.ai.evil.test/v1" },
    { baseUrl: "https://proxy.example.test/v1" },
    { baseUrl: "http://api.mistral.ai/v1" },
    { baseUrl: "https://user@api.mistral.ai/v1" },
    { baseUrl: "https://api.mistral.ai/v1?model=gemini" },
    { baseUrl: "https://api.mistral.ai/v1#route" },
    { baseUrl: "https://api.mistral.ai/other" },
  ])("rejects resolved identity, API, or endpoint substitution: %j", (changes) => {
    expect(() =>
      assertDirectPdfAnalysisModel({
        candidate: directCandidate,
        model: { ...directModel, ...changes },
      }),
    ).toThrow("unknown proxy routing");
  });

  it.each([
    { proxy: { mode: "env-proxy" as const } },
    { proxy: { mode: "explicit-proxy" as const, url: "https://proxy.example.test" } },
    { tls: { insecureSkipVerify: true } },
  ])("rejects unverified transport overrides: %j", (request) => {
    expect(() =>
      assertDirectPdfAnalysisModel({ candidate: directCandidate, model: directModel, request }),
    ).toThrow("unknown proxy routing");
  });

  it("refuses to discard image evidence when model metadata is text-only", () => {
    expect(() =>
      assertDirectPdfAnalysisModel({
        candidate: directCandidate,
        model: { ...directModel, input: ["text"] },
        requiresImages: true,
      }),
    ).toThrow("image evidence cannot be dropped");
  });
});
