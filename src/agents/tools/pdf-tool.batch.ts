import { toErrorObject } from "../../infra/errors.js";
import { extractPdfContent } from "../../media/pdf-extract.js";
import {
  bindOperatorModelExecution,
  type AdmittedRunOperatorAuthority,
} from "../admitted-run-context.js";
import { recordModelFallbackStop } from "../model-fallback-stop.js";
import type { PreparedModelRuntimeSnapshot } from "../prepared-model-runtime.js";
import { selectPreparedMediaUnderstandingProviders } from "../prepared-model-runtime.media.js";
import {
  extractPdfWithProvider,
  findPreparedDocumentExtractor,
  prepareProviderPdf,
  providerPdfContent,
  type PdfExtractionRoute,
} from "./pdf-tool.extract.js";
import type { PdfAnalysisContent } from "./pdf-tool.helpers.js";

const PDF_MIN_TEXT_CHARS = 200;
const PDF_MAX_PIXELS = 4_000_000;

export async function extractPdfBatch(params: {
  route: PdfExtractionRoute;
  loadedPdfs: readonly { buffer: Buffer; fileName: string }[];
  preparedRuntime: Pick<
    PreparedModelRuntimeSnapshot,
    "agentDir" | "acquireMediaCapabilityProviders" | "pluginRegistry"
  > &
    Partial<Pick<PreparedModelRuntimeSnapshot, "metadataSnapshot">> &
    Parameters<typeof extractPdfWithProvider>[0]["preparedModelRuntime"];
  workspaceDir?: string;
  operatorAuthority?: AdmittedRunOperatorAuthority;
  signal?: AbortSignal;
  pageNumbers?: number[];
  maxPages: number;
  password?: string;
  onAcquired: (resource: AsyncDisposable) => void;
  assertModelCurrent: () => void;
}) {
  const {
    route,
    loadedPdfs,
    preparedRuntime,
    workspaceDir: runtimeWorkspaceDir,
    operatorAuthority,
    signal: modelSignal,
    pageNumbers,
    maxPages: configuredMaxPages,
    password,
    onAcquired,
    assertModelCurrent,
  } = params;
  const contents: PdfAnalysisContent[] = [];
  const provenance: Array<
    | ReturnType<typeof providerPdfContent>["provenance"]
    | {
        backend: "local";
        extractor: "document-extract";
        fileName: string;
        source: "tool" | "default";
      }
  > = [];

  if (route.kind === "local") {
    for (const pdf of loadedPdfs) {
      assertModelCurrent();
      contents.push(
        await extractPdfContent({
          ...(modelSignal ? { signal: modelSignal } : {}),
          buffer: pdf.buffer,
          maxPages: configuredMaxPages,
          maxPixels: PDF_MAX_PIXELS,
          minTextChars: PDF_MIN_TEXT_CHARS,
          ...(password ? { password } : {}),
          pageNumbers,
          config: preparedRuntime.config,
        }),
      );
      provenance.push({
        backend: "local",
        extractor: "document-extract",
        source: route.source,
        fileName: pdf.fileName,
      });
    }
    return { contents, provenance };
  }
  try {
    const extractionExecution = bindOperatorModelExecution(operatorAuthority, {
      provider: route.provider,
      model: route.model,
      configuredDefault: route.source === "config",
    });
    if (extractionExecution) {
      onAcquired({
        async [Symbol.asyncDispose]() {
          extractionExecution.release();
        },
      });
    }
    const extractionSignal = extractionExecution
      ? modelSignal
        ? AbortSignal.any([modelSignal, extractionExecution.signal])
        : extractionExecution.signal
      : modelSignal;
    const capture = preparedRuntime.acquireMediaCapabilityProviders?.({
      mediaUnderstandingProviderId: route.provider,
    });
    if (capture) {
      onAcquired({ [Symbol.asyncDispose]: () => capture.release() });
    }
    const assertResourcesOpen = () => {
      assertModelCurrent();
      extractionExecution?.assertCurrent();
      capture?.assertOpen();
    };
    assertResourcesOpen();
    const { extractDocumentText, limits } = findPreparedDocumentExtractor({
      route,
      preparedModelRuntime: preparedRuntime,
      providers: capture
        ? (capture.providers.mediaUnderstandingProviders ?? [])
        : (preparedRuntime.mediaCapabilityProviders?.mediaUnderstandingProviders ??
          selectPreparedMediaUnderstandingProviders(preparedRuntime, route.provider) ??
          []),
    });
    const preparedPdfs = [];
    for (const pdf of loadedPdfs) {
      assertResourcesOpen();
      preparedPdfs.push(
        await prepareProviderPdf({
          ...pdf,
          limits,
          maxPages: configuredMaxPages,
          pageNumbers,
          signal: extractionSignal,
        }),
      );
    }
    for (const pdf of preparedPdfs) {
      assertResourcesOpen();
      const extracted = await extractPdfWithProvider({
        ...pdf,
        route,
        preparedModelRuntime: preparedRuntime,
        agentDir: preparedRuntime.agentDir,
        workspaceDir: runtimeWorkspaceDir,
        extractDocumentText,
        signal: extractionSignal,
        assertResourcesOpen,
      });
      const result = providerPdfContent(extracted, route, pdf.filename, Boolean(pageNumbers));
      contents.push(result.content);
      provenance.push(result.provenance);
    }
  } catch (error) {
    const terminal = toErrorObject(error, "PDF extraction failed");
    recordModelFallbackStop(terminal);
    throw terminal;
  }
  return { contents, provenance };
}
