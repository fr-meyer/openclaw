import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  clearRuntimeConfigSnapshot,
  setRuntimeConfigSnapshot,
} from "../config/runtime-snapshot.js";
import { NON_ENV_SECRETREF_MARKER } from "../secrets/provider-credential-values.js";
import { looksLikeSecretSentinel, resolveSecretSentinel } from "../secrets/sentinel.js";
import { resolveExternalCliAuthScopeFromConfig } from "./auth-profiles/external-cli-scope.js";
import { applySecretRefHeaderSentinels } from "./model-auth-model.js";
import {
  attachModelProviderRequestTransport,
  getModelProviderRequestTransport,
} from "./provider-request-config.js";

beforeEach(() => clearRuntimeConfigSnapshot());
afterEach(() => clearRuntimeConfigSnapshot());

describe("applySecretRefHeaderSentinels", () => {
  it("sentinelizes provider request-only SecretRefs without a model header carrier", () => {
    const sourceConfig = {
      models: {
        providers: {
          mistral: {
            baseUrl: "https://api.mistral.ai/v1",
            api: "openai-completions" as const,
            request: {
              headers: { "X-Managed": NON_ENV_SECRETREF_MARKER },
              auth: {
                mode: "authorization-bearer" as const,
                token: "secretref-env:MISTRAL_BEARER_TOKEN",
              },
            },
            models: [],
          },
        },
      },
    };
    const runtimeRequest = {
      headers: { "X-Managed": "runtime-managed-secret" },
      auth: {
        mode: "authorization-bearer" as const,
        token: "runtime-bearer-secret",
      },
    };
    const runtimeConfig = {
      models: {
        providers: {
          mistral: {
            ...sourceConfig.models.providers.mistral,
            request: runtimeRequest,
          },
        },
      },
    };
    setRuntimeConfigSnapshot(runtimeConfig, sourceConfig);

    const result = applySecretRefHeaderSentinels(
      attachModelProviderRequestTransport({ provider: "mistral", headers: {} }, runtimeRequest),
      sourceConfig,
    );

    const request = getModelProviderRequestTransport(result);
    const requestHeaderSentinel = request?.headers?.["X-Managed"] ?? "";
    expect(looksLikeSecretSentinel(requestHeaderSentinel)).toBe(true);
    expect(resolveSecretSentinel(requestHeaderSentinel)).toBe("runtime-managed-secret");
    const requestTokenSentinel =
      request?.auth?.mode === "authorization-bearer" ? request.auth.token : "";
    expect(looksLikeSecretSentinel(requestTokenSentinel)).toBe(true);
    expect(resolveSecretSentinel(requestTokenSentinel)).toBe("runtime-bearer-secret");
  });
});

it("includes the extraction provider in configured auth scope", () => {
  const scope = resolveExternalCliAuthScopeFromConfig({
    agents: {
      defaults: { pdfExtractionModel: "mistral/mistral-ocr-4-1", pdfModel: "openai/gpt-5.4-mini" },
    },
  });
  expect(scope?.providerIds).toEqual(expect.arrayContaining(["mistral", "openai"]));
});
