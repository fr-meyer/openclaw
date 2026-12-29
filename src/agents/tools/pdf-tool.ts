import { normalizeMimeType } from "@openclaw/media-core/mime";
import { asFiniteNumber } from "@openclaw/normalization-core/number-coercion";
import { asRecord } from "@openclaw/normalization-core/record-coerce";
import { normalizeOptionalString } from "@openclaw/normalization-core/string-coerce";
import { Type } from "typebox";
import { attachInternalToolResultContentSource } from "../../../packages/agent-core/src/internal-hooks.js";
import { omitNullRequestHeaders } from "../../../packages/llm-core/src/utils/request-headers.js";
import type { OpenClawConfig } from "../../config/types.openclaw.js";
import { captureAmbientGatewayOperatorAuthority } from "../../gateway/operator-invocation-authority.js";
import { createMediaAssistantTextCoercer } from "../../media-understanding/assistant-text.js";
import { providerSupportsNativePdfDocument } from "../../media-understanding/defaults.js";
import {
  classifyMediaReferenceSource,
  normalizeMediaReferenceSource,
} from "../../media/media-reference.js";
import { loadWebMediaRaw } from "../../media/web-media.js";
import { runWithAsyncWorkResources } from "../../shared/async-work-resources.js";
import { trackAsyncWork } from "../../shared/async-work-scope.js";
import {
  assertOperatorModelAllowed,
  bindOperatorModelExecution,
  type AdmittedRunOperatorAuthority,
} from "../admitted-run-context.js";
import type { AuthProfileStore } from "../auth-profiles/types.js";
import { resolveModelAsync } from "../embedded-agent-runner/model.js";
import { abortable } from "../embedded-agent-runner/run/abortable.js";
import { requireApiKey } from "../model-auth.js";
import {
  resolveAllowedImageFallbackCandidates,
  runWithImageModelFallback,
} from "../model-fallback-image.js";
import type { ModelRef } from "../model-selection.js";
import {
  acquireAgentRunPreparedModelRuntime,
  type PreparedModelRuntimeLease,
  type PreparedModelRuntimeSnapshot,
} from "../prepared-model-runtime.js";
import { acquirePreparedModelRuntimeSnapshotInvocation } from "../prepared-model-runtime.resources.js";
import { getModelProviderRequestTransport } from "../provider-request-config.js";
import { createSandboxBridgeReadFile } from "../sandbox-media-paths.js";
import { optionalFiniteNumberSchema } from "../schema/typebox.js";
import { completeWithPreparedSimpleCompletionModel } from "../simple-completion-execution.js";
import { prepareSimpleCompletionModel } from "../simple-completion-runtime.js";
import type { ToolFsPolicy } from "../tool-fs-policy.js";
import { textResult, ToolInputError, type AnyAgentTool } from "./common.js";
import { coerceImageModelConfig } from "./image-tool.helpers.js";
import {
  buildMediaReferenceDetails,
  buildTextToolResult,
  REMOTE_MEDIA_READ_IDLE_TIMEOUT_MS,
  resolveMediaToolSandboxConfig,
  resolveMediaToolReferenceAccess,
  resolveMediaAnalysisParams,
  type MediaToolSandbox,
} from "./media-tool-shared.js";
import {
  applyAgentDefaultModelConfig,
  hasToolModelConfig,
  prepareToolAuthProfileStore,
} from "./model-config.helpers.js";
import { anthropicAnalyzePdf, geminiAnalyzePdf } from "./pdf-native-providers.js";
import {
  assertMistralPdfAnalysisPrimary,
  resolveMistralPdfAnalysisCandidates,
  assertMistralPdfAnalysisModel,
} from "./pdf-tool.analysis-policy.js";
import { extractPdfBatch } from "./pdf-tool.batch.js";
import { resolvePdfExtractionRoute } from "./pdf-tool.extract.js";
import { buildPdfExtractionContext, parsePageRange, resolvePdfInputs } from "./pdf-tool.helpers.js";
import {
  coercePdfModelConfig,
  type PdfToolActiveModel,
  resolvePdfModelConfigForTool,
  resolvePdfToolMaxTokens,
} from "./pdf-tool.model-config.js";

const coercePdfAssistantText = createMediaAssistantTextCoercer("PDF");

const DEFAULT_PROMPT = "Analyze this PDF document.";
const DEFAULT_MAX_PDFS = 10;
const DEFAULT_MAX_BYTES_MB = 10;
const DEFAULT_MAX_PAGES = 20;

const PdfToolSchema = Type.Object({
  prompt: Type.Optional(Type.String()),
  pdf: Type.Optional(Type.String({ description: "One PDF path/URL." })),
  pdfs: Type.Optional(
    Type.Array(Type.String(), {
      description: "PDF paths/URLs; max 10.",
    }),
  ),
  pages: Type.Optional(
    Type.String({
      description: 'Pages, e.g. "1-5", "1,3,5-7"; default all, up to configured limit.',
    }),
  ),
  password: Type.Optional(Type.String({ description: "Password for encrypted PDFs." })),
  extraction: Type.Optional(
    Type.Union([Type.Literal("auto"), Type.Literal("local")], {
      description:
        "Use configured PDF extraction (auto), or force local extraction. Extracted content still goes to the analysis model.",
    }),
  ),
  extractionModel: Type.Optional(
    Type.String({
      description:
        "Explicit PDF extraction provider/model. The provider receives the entire PDF, even for selected pages.",
    }),
  ),
  model: Type.Optional(Type.String()),
  maxBytesMb: optionalFiniteNumberSchema({ exclusiveMinimum: 0 }),
});

function hasExplicitPdfToolModelConfig(config?: OpenClawConfig): boolean {
  return (
    hasToolModelConfig(coercePdfModelConfig(config)) ||
    hasToolModelConfig(coerceImageModelConfig(config))
  );
}

export function createPdfTool(options?: {
  config?: OpenClawConfig;
  agentId?: string;
  agentDir?: string;
  authProfileStore?: AuthProfileStore;
  workspaceDir?: string;
  cwd?: string;
  preparedModelRuntime?: PreparedModelRuntimeSnapshot;
  sandbox?: MediaToolSandbox;
  fsPolicy?: ToolFsPolicy;
  mediaHostReadAllowed?: boolean;
  activeModel?: PdfToolActiveModel;
}): AnyAgentTool | null {
  const agentDir = (options?.preparedModelRuntime?.agentDir ?? options?.agentDir)?.trim();
  const config = options?.preparedModelRuntime?.config ?? options?.config;
  const toolWorkspaceDir = options?.preparedModelRuntime?.workspaceDir ?? options?.workspaceDir;
  const hasExplicitModelConfig = hasExplicitPdfToolModelConfig(config);
  if (!agentDir) {
    if (hasExplicitModelConfig) {
      throw new Error("createPdfTool requires agentDir when enabled");
    }
    return null;
  }

  const resolveInitialModelConfig = (authStore: AuthProfileStore | undefined) =>
    resolvePdfModelConfigForTool({
      cfg: config,
      workspaceDir: toolWorkspaceDir,
      authStore,
      activeModel: options?.activeModel,
    });
  const registrationPdfModelConfig = hasExplicitModelConfig
    ? resolveInitialModelConfig(options?.authProfileStore)
    : null;
  if (!registrationPdfModelConfig && hasExplicitModelConfig) {
    return null;
  }

  const maxBytesMbDefault = config?.agents?.defaults?.pdfMaxMb;
  const maxPagesDefault = config?.agents?.defaults?.pdfMaxPages;
  const configuredMaxBytesMb = asFiniteNumber(maxBytesMbDefault) ?? DEFAULT_MAX_BYTES_MB;
  const configuredMaxPages = Math.floor(asFiniteNumber(maxPagesDefault) ?? DEFAULT_MAX_PAGES);

  const description =
    'Analyze PDF(s): Explicit OCR or local extraction takes precedence over native Anthropic/Google PDF input. pdf one; pdfs max 10; prompt says inspection. `pages` selects up to the configured page limit from a range ("1-5", "1,3,5-7"); `password` opens encrypted PDFs (local extraction only).';
  const remoteMediaSsrfPolicy = config?.tools?.web?.fetch?.ssrfPolicy;

  const executePdf = async (
    record: Record<string, unknown>,
    signal: AbortSignal | undefined,
    onAcquired: (resource: AsyncDisposable) => void,
    assertResourcesOpen: (() => void) | undefined,
    operatorAuthority: AdmittedRunOperatorAuthority | undefined,
  ): Promise<Awaited<ReturnType<AnyAgentTool["execute"]>>> => {
    const pdfInputs = resolvePdfInputs(record);

    if (pdfInputs.length > DEFAULT_MAX_PDFS) {
      return textResult(
        `Too many PDFs: ${pdfInputs.length} provided, maximum is ${DEFAULT_MAX_PDFS}. Please reduce the number.`,
        { error: "too_many_pdfs", count: pdfInputs.length, max: DEFAULT_MAX_PDFS },
      );
    }

    const {
      prompt: promptRaw,
      modelOverride,
      maxBytesMb,
    } = resolveMediaAnalysisParams(record, DEFAULT_PROMPT);
    const maxBytes = Math.floor((maxBytesMb ?? configuredMaxBytesMb) * 1024 * 1024);

    const configuredRoute = resolvePdfExtractionRoute({ args: {}, config });
    const configuredMistral =
      configuredRoute.kind === "provider" && configuredRoute.provider === "mistral";
    const route = resolvePdfExtractionRoute({ args: record, config });
    const requireDirectAnalysis =
      configuredMistral || (route.kind === "provider" && route.provider === "mistral");
    if (requireDirectAnalysis) {
      assertMistralPdfAnalysisPrimary(config);
    }
    const extractionSelection =
      route.kind === "provider"
        ? {
            provider: route.provider,
            model: route.model,
            configuredDefault: route.source === "config",
          }
        : undefined;
    if (extractionSelection) {
      assertOperatorModelAllowed(operatorAuthority, extractionSelection);
      if (record.password !== undefined) {
        throw new ToolInputError(
          'password is not supported with provider PDF extraction. Use extraction="local" for encrypted PDFs.',
        );
      }
    }
    const pagesRaw = normalizeOptionalString(record.pages);
    if (route.kind === "provider" && record.pages !== undefined && !pagesRaw) {
      throw new ToolInputError("pages must select at least one PDF page.");
    }
    const pageSelection = pagesRaw
      ? parsePageRange(pagesRaw, configuredMaxPages, route.kind === "provider")
      : undefined;
    const pageNumbers = pageSelection?.pages;
    const password = typeof record.password === "string" ? record.password : undefined;

    let pdfModelConfig = registrationPdfModelConfig;
    if (!pdfModelConfig) {
      const authStore = await prepareToolAuthProfileStore(options);
      signal?.throwIfAborted();
      assertResourcesOpen?.();
      pdfModelConfig = resolveInitialModelConfig(authStore);
    }
    if (!pdfModelConfig) {
      throw new ToolInputError("No PDF model configured.");
    }
    const selectedAnalysis = resolveAllowedImageFallbackCandidates({
      cfg: applyAgentDefaultModelConfig(config, "imageModel", pdfModelConfig),
      modelOverride,
      manifestPlugins: options?.preparedModelRuntime?.metadataSnapshot,
      operatorAuthority,
    });

    const sandboxConfig = resolveMediaToolSandboxConfig(
      options?.sandbox,
      options?.fsPolicy?.workspaceOnly,
    );

    const loadedPdfs: Array<{
      buffer: Buffer;
      resolvedInput: string;
      fileName: string;
      rewrittenFrom?: string;
    }> = [];
    // A downloaded PDF is web content: its analysis taints the turn like web_fetch.
    let loadedRemotePdf = false;

    for (const pdfRaw of pdfInputs) {
      // Stop before starting the next sequential download when the run was
      // aborted, so a dead run cannot keep pulling remote PDFs.
      signal?.throwIfAborted();
      const trimmed = normalizeMediaReferenceSource(pdfRaw);
      const refInfo = classifyMediaReferenceSource(trimmed, { allowDataUrl: false });
      const { isHttpUrl } = refInfo;

      if (refInfo.hasUnsupportedScheme) {
        return textResult(
          `Unsupported PDF reference: ${pdfRaw}. Use a file path, file:// URL, or http(s) URL.`,
          { error: "unsupported_pdf_reference", pdf: pdfRaw },
        );
      }

      if (sandboxConfig && isHttpUrl) {
        throw new Error("Sandboxed PDF tool does not allow remote URLs.");
      }

      const { resolvedPath, localRoots, rewrittenFrom } = await resolveMediaToolReferenceAccess({
        input: trimmed,
        isDataUrl: false,
        workspaceDir: toolWorkspaceDir,
        cwd: options?.cwd,
        fsPolicy: options?.fsPolicy,
        mediaHostReadAllowed: options?.mediaHostReadAllowed,
        sandbox: sandboxConfig,
      });
      if (resolvedPath === null) {
        throw new Error("PDF reference resolved without a path.");
      }

      const media = await loadWebMediaRaw(resolvedPath, {
        maxBytes,
        ...(sandboxConfig
          ? {
              sandboxValidated: true,
              readFile: createSandboxBridgeReadFile({ sandbox: sandboxConfig }),
            }
          : {
              localRoots,
              ...(toolWorkspaceDir ? { workspaceDir: toolWorkspaceDir } : {}),
              ...(isHttpUrl ? { readIdleTimeoutMs: REMOTE_MEDIA_READ_IDLE_TIMEOUT_MS } : {}),
              ssrfPolicy: remoteMediaSsrfPolicy,
              // An aborted run must disconnect its in-flight download.
              ...(signal ? { requestInit: { signal } } : {}),
            }),
      });

      if (normalizeMimeType(media.contentType) !== "application/pdf") {
        throw new Error(`Expected PDF but got ${media.contentType ?? media.kind}: ${pdfRaw}`);
      }

      loadedPdfs.push({
        buffer: media.buffer,
        resolvedInput: resolvedPath,
        fileName: media.fileName || "document.pdf",
        ...(rewrittenFrom ? { rewrittenFrom } : {}),
      });
      loadedRemotePdf ||= isHttpUrl;
    }

    // Do not issue a paid PDF-model call for an already-aborted run.
    signal?.throwIfAborted();
    const { agentId, authProfileStore, activeModel, preparedModelRuntime } = options ?? {};
    const workspaceDir = toolWorkspaceDir || undefined;
    const explicitSelectionLimit = pageSelection?.truncated
      ? pageSelection.pages.length
      : undefined;
    const requestedCfg = applyAgentDefaultModelConfig(config, "imageModel", pdfModelConfig);

    let acquiredRuntime = preparedModelRuntime;
    let runtimeLease: PreparedModelRuntimeLease | undefined;
    if (!acquiredRuntime) {
      const acquireRuntime = trackAsyncWork(async () => {
        const lease = await acquireAgentRunPreparedModelRuntime(
          {
            agentDir,
            ...(agentId ? { agentId } : {}),
            config: requestedCfg ?? {},
            ...(route.kind === "provider"
              ? {
                  runtimePluginSelections: [
                    ...selectedAnalysis.map(({ provider, model }) => ({
                      provider,
                      modelId: model,
                      agentId,
                    })),
                    { provider: route.provider, modelId: route.model, agentId },
                  ],
                }
              : {}),
            ...(workspaceDir ? { workspaceDir } : {}),
          },
          { abortSignal: signal },
        );
        // The execution owns even a late acquisition before setup can admit cleanup work.
        onAcquired(lease);
        runtimeLease = lease;
        return lease.snapshot;
      });
      acquiredRuntime = signal ? await abortable(signal, acquireRuntime) : await acquireRuntime;
    }
    const preparedRuntime = acquiredRuntime;
    const analyze = async () => {
      if (
        config?.agents?.defaults?.pdfExtractionModel?.trim() !==
        preparedRuntime.config.agents?.defaults?.pdfExtractionModel?.trim()
      ) {
        throw new ToolInputError(
          "PDF extraction settings changed in the active runtime generation. Retry the PDF request.",
        );
      }
      const runtimeAgentDir = preparedRuntime.agentDir;
      const runtimeWorkspaceDir = preparedRuntime.workspaceDir ?? workspaceDir;
      const runtimeAuthProfileStore = hasExplicitPdfToolModelConfig(preparedRuntime.config)
        ? authProfileStore
        : await prepareToolAuthProfileStore({
            agentDir: runtimeAgentDir,
            authProfileStore,
          });
      signal?.throwIfAborted();
      assertResourcesOpen?.();
      const committedPdfModelConfig = resolvePdfModelConfigForTool({
        cfg: preparedRuntime.config,
        ...(runtimeWorkspaceDir ? { workspaceDir: runtimeWorkspaceDir } : {}),
        authStore: runtimeAuthProfileStore,
        activeModel,
      });
      if (!committedPdfModelConfig) {
        throw new ToolInputError("No PDF model configured in the active runtime generation.");
      }
      const effectiveCfg = applyAgentDefaultModelConfig(
        preparedRuntime.config,
        "imageModel",
        committedPdfModelConfig,
      );
      if (requireDirectAnalysis) {
        const candidates = resolveMistralPdfAnalysisCandidates({
          cfg: effectiveCfg ?? preparedRuntime.config,
          modelOverride,
          manifestPlugins: preparedRuntime.metadataSnapshot,
        });
        const stores = preparedRuntime.createStores();
        for (const candidate of candidates) {
          signal?.throwIfAborted();
          assertResourcesOpen?.();
          const resolved = await resolveModelAsync(
            candidate.provider,
            candidate.model,
            runtimeAgentDir,
            effectiveCfg,
            {
              ...stores,
              preparedModelRuntime: preparedRuntime,
              workspaceDir: runtimeWorkspaceDir,
              agentId,
              abortSignal: signal,
              modelIdSource: "selected",
              allowBundledStaticCatalogFallback: true,
              skipAgentDiscovery: true,
            },
          );
          if (resolved.error || !resolved.model) {
            throw new ToolInputError(
              resolved.error ??
                `Unknown PDF analysis model: ${candidate.provider}/${candidate.model}`,
            );
          }
          assertMistralPdfAnalysisModel({
            candidate,
            model: resolved.model,
            request: getModelProviderRequestTransport(resolved.model),
          });
        }
      }
      let nativePdfs: Array<{ base64: string }> | undefined;
      let extractionBatch: Awaited<ReturnType<typeof extractPdfBatch>> | undefined;
      const fallbackResult = await runWithImageModelFallback({
        cfg: effectiveCfg,
        manifestPlugins: preparedRuntime.metadataSnapshot,
        modelOverride,
        operatorAuthority,
        abortSignal: signal,
        run: async (provider, modelId, configuredDefault) => {
          let modelForAuthorization: (ModelRef & { configuredDefault: boolean }) | undefined;
          let modelExecution: ReturnType<typeof bindOperatorModelExecution>;
          let modelSignal = signal;
          const assertModelCurrent = () => {
            modelSignal?.throwIfAborted();
            assertResourcesOpen?.();
            modelExecution?.assertCurrent();
            if (modelForAuthorization) {
              assertOperatorModelAllowed(operatorAuthority, modelForAuthorization);
            }
          };
          const resolveAuthorizedModel: typeof resolveModelAsync = async (...args) => {
            const resolved = await resolveModelAsync(...args);
            if (resolved.model) {
              if (requireDirectAnalysis) {
                assertMistralPdfAnalysisModel({
                  candidate: { provider, model: modelId },
                  model: resolved.model,
                  request: getModelProviderRequestTransport(resolved.model),
                });
              }
              const logicalRef = resolved.logicalRef;
              if (
                !modelForAuthorization ||
                modelForAuthorization.provider !== logicalRef?.provider ||
                modelForAuthorization.model !== logicalRef?.model
              ) {
                modelExecution?.release();
                modelForAuthorization = logicalRef && { ...logicalRef, configuredDefault };
                const execution = bindOperatorModelExecution(
                  operatorAuthority,
                  modelForAuthorization,
                );
                modelExecution = execution;
                if (execution) {
                  onAcquired({
                    async [Symbol.asyncDispose]() {
                      execution.release();
                    },
                  });
                }
                modelSignal = execution
                  ? signal
                    ? AbortSignal.any([signal, execution.signal])
                    : execution.signal
                  : signal;
              }
              assertModelCurrent();
            }
            return resolved;
          };
          const prepared = await prepareSimpleCompletionModel(
            {
              cfg: effectiveCfg,
              agentId,
              provider,
              modelId,
              modelIdSource: "selected",
              allowBundledStaticCatalogFallback: true,
              skipAgentDiscovery: true,
              allowMissingApiKeyModes: ["aws-sdk"],
              preparedModelRuntime: preparedRuntime,
              workspaceDir: runtimeWorkspaceDir,
              modelResolver: resolveAuthorizedModel,
              signal,
            },
            assertModelCurrent,
          );
          assertModelCurrent();
          if (!("model" in prepared)) {
            throw new Error(prepared.error);
          }
          const { model, auth } = prepared;
          const apiKey =
            auth.mode === "aws-sdk" && model.api === "bedrock-converse-stream"
              ? (auth.apiKey ?? "")
              : requireApiKey(auth, model.provider);

          if (
            route.kind === "local" &&
            route.source === "default" &&
            providerSupportsNativePdfDocument({ providerId: provider })
          ) {
            if (password) {
              throw new Error(
                `password is not supported with native PDF providers (${provider}/${modelId}). Remove password, or use a non-native model for encrypted PDFs.`,
              );
            }
            if (pageNumbers && pageNumbers.length > 0) {
              throw new Error(
                `pages is not supported with native PDF providers (${provider}/${modelId}). Remove pages, or use a non-native model for page filtering.`,
              );
            }

            // Encode only native requests, once across retries, after checking cancellation.
            assertModelCurrent();
            const pdfs = (nativePdfs ??= loadedPdfs.map(({ buffer }) => ({
              base64: buffer.toString("base64"),
            })));

            const analyzePdf =
              provider === "anthropic"
                ? anthropicAnalyzePdf
                : provider === "google"
                  ? geminiAnalyzePdf
                  : undefined;
            if (analyzePdf) {
              const text = await analyzePdf({
                model,
                apiKey,
                modelId,
                prompt: promptRaw,
                pdfs,
                ...(provider === "anthropic"
                  ? { maxTokens: resolvePdfToolMaxTokens(model.maxTokens) }
                  : {}),
                baseUrl: model.baseUrl,
                requestConfig: {
                  headers: omitNullRequestHeaders(model.headers),
                  request: getModelProviderRequestTransport(model),
                },
                signal: modelSignal,
              });
              assertModelCurrent();
              return { text, provider, model: modelId, native: true, truncationNotices: [] };
            }
          }

          if (requireDirectAnalysis) {
            assertMistralPdfAnalysisModel({
              candidate: { provider, model: modelId },
              model,
              request: getModelProviderRequestTransport(model),
            });
          }
          assertModelCurrent();
          extractionBatch ??= await extractPdfBatch({
            route,
            loadedPdfs,
            preparedRuntime,
            workspaceDir: runtimeWorkspaceDir,
            operatorAuthority,
            signal: modelSignal,
            maxPages: configuredMaxPages,
            pageNumbers,
            password,
            onAcquired,
            assertModelCurrent,
          });
          const extractions = extractionBatch.contents;
          let effectiveExtractions = extractions;
          const hasImages = extractions.some((e) => e.images.length > 0);
          if (hasImages && !model.input?.includes("image")) {
            if (requireDirectAnalysis) {
              assertMistralPdfAnalysisModel({
                candidate: { provider, model: modelId },
                model,
                request: getModelProviderRequestTransport(model),
                requiresImages: true,
              });
            }
            if (route.kind === "provider") {
              throw new ToolInputError(
                `PDF OCR contains images; ${provider}/${modelId} must declare image input to preserve visual analysis.`,
              );
            }
            const hasText = extractions.some((e) => e.text.trim().length > 0);
            if (!hasText) {
              throw new Error(
                `Model ${provider}/${modelId} does not support images and PDF has no extractable text.`,
              );
            }
            effectiveExtractions = extractions.map((extraction) =>
              extraction.images.length > 0
                ? {
                    text: extraction.text,
                    images: [],
                    metadata: {
                      ...extraction.metadata,
                      textTruncated: extraction.metadata?.textTruncated ?? false,
                      imagesTruncated: true,
                    },
                  }
                : extraction,
            );
          }

          const { context, truncationNotices } = buildPdfExtractionContext(
            promptRaw,
            effectiveExtractions,
            explicitSelectionLimit,
            model,
            loadedRemotePdf,
          );
          // A run cancelled mid-dispatch must not buy another provider call.
          assertModelCurrent();
          const completion = trackAsyncWork(() =>
            completeWithPreparedSimpleCompletionModel({
              model,
              auth,
              context,
              cfg: effectiveCfg,
              options: {
                maxTokens: resolvePdfToolMaxTokens(model.maxTokens),
                signal: modelSignal,
              },
              assertCurrent: assertModelCurrent,
            }),
          );
          const message = modelSignal ? await abortable(modelSignal, completion) : await completion;
          assertModelCurrent();
          const text = coercePdfAssistantText({ message, provider, model: modelId });
          return {
            text,
            provider,
            model: modelId,
            native: false,
            truncationNotices,
          };
        },
      });

      const { truncationNotices, ...completionResult } = fallbackResult.result;
      const result = {
        ...completionResult,
        attempts: fallbackResult.attempts.map((a) => ({
          provider: a.provider,
          model: a.model,
          error: a.error,
        })),
      };

      const pdfDetails = buildMediaReferenceDetails(loadedPdfs, "pdf");

      const text = [...truncationNotices, result.text].join("\n");
      const toolResult = buildTextToolResult(
        { ...result, text },
        {
          native: result.native,
          analysisModel: `${result.provider}/${result.model}`,
          ...(!result.native && extractionBatch ? { extraction: extractionBatch.provenance } : {}),
          ...pdfDetails,
        },
      );
      return loadedRemotePdf
        ? attachInternalToolResultContentSource(toolResult, "network")
        : toolResult;
    };
    return await (runtimeLease ? runtimeLease.run(analyze) : analyze());
  };

  return {
    label: "PDF",
    name: "pdf",
    description,
    parameters: PdfToolSchema,
    execute: async (_toolCallId, args, signal) => {
      const record = asRecord(args);
      return runWithAsyncWorkResources(async (onAcquired) => {
        const runtimeResources = new AsyncDisposableStack();
        const capturedOperator = await captureAmbientGatewayOperatorAuthority({
          missingBindingError: () =>
            new Error("PDF analysis requires its current Gateway binding."),
          retainInherited: true,
        });
        const releaseOperator = capturedOperator.release;
        onAcquired({
          release: async () => {
            try {
              await runtimeResources.disposeAsync();
            } finally {
              releaseOperator?.();
            }
          },
        });
        const operatorAuthority = capturedOperator.authority;
        const executionSignal = operatorAuthority?.signal
          ? signal
            ? AbortSignal.any([signal, operatorAuthority.signal])
            : operatorAuthority.signal
          : signal;
        capturedOperator.assertInvocationCurrent?.();
        const suppliedClaim = options?.preparedModelRuntime
          ? acquirePreparedModelRuntimeSnapshotInvocation(options.preparedModelRuntime)
          : undefined;
        if (suppliedClaim) {
          runtimeResources.defer(() => suppliedClaim.release());
        }
        const execute = () =>
          executePdf(
            record,
            executionSignal,
            (resource) => {
              runtimeResources.use(resource);
            },
            () => {
              capturedOperator.assertInvocationCurrent?.();
              suppliedClaim?.assertOpen();
              executionSignal?.throwIfAborted();
            },
            operatorAuthority,
          );
        return suppliedClaim ? suppliedClaim.run(execute) : execute();
      });
    },
  };
}
