import { resolveGlobalSingleton } from "../../shared/global-singleton.js";
import type { PluginManagedTaskFlowRuntime, PluginRuntime } from "./types.js";

// This association is routing, not authority. The genuine Gateway issuer still
// verifies the facet, producer enrollment, exact record/current view and invocation.
const facets = resolveGlobalSingleton(
  Symbol.for("openclaw.pluginRuntimeManagedTaskFlowFacets"),
  () => new WeakMap<PluginRuntime, PluginManagedTaskFlowRuntime>(),
);

export function associateManagedTaskFlowFacet(
  runtime: PluginRuntime,
  facet: PluginManagedTaskFlowRuntime,
): void {
  if (facets.has(runtime)) {
    throw new Error("Plugin runtime TaskFlow association already exists");
  }
  facets.set(runtime, facet);
}

export function getManagedTaskFlowFacet(
  runtime: PluginRuntime,
): PluginManagedTaskFlowRuntime | undefined {
  return facets.get(runtime);
}
