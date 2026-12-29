import { prepareMediaCapabilityProviders } from "../plugins/capability-provider-runtime.js";
import type { PreparedModelRuntimeSnapshot } from "./prepared-model-runtime.types.js";

export function selectPreparedMediaUnderstandingProviders(
  runtime: Pick<PreparedModelRuntimeSnapshot, "config" | "pluginRegistry"> &
    Partial<Pick<PreparedModelRuntimeSnapshot, "metadataSnapshot">>,
  providerId: string,
) {
  if (!runtime.pluginRegistry || !runtime.metadataSnapshot) {
    return undefined;
  }
  return prepareMediaCapabilityProviders({
    cfg: runtime.config,
    pluginMetadataSnapshot: runtime.metadataSnapshot,
    registry: runtime.pluginRegistry,
    mediaUnderstandingProviderId: providerId,
  }).mediaUnderstandingProviders;
}
