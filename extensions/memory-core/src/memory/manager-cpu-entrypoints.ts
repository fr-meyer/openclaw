import { createPluginRuntimeProcessEntrypoint } from "openclaw/plugin-sdk/process-runtime";

export const memoryCpuProcessEntrypoints = {
  search: createPluginRuntimeProcessEntrypoint("memorySearch", import.meta.url),
  index: createPluginRuntimeProcessEntrypoint("memoryIndex", import.meta.url),
  publication: createPluginRuntimeProcessEntrypoint("memoryPublication", import.meta.url),
  // Existing internal descriptor for the legacy owner. Worker builds use package metadata.
  boundedAdmission: {
    currentModuleUrl: import.meta.url,
    sourceWorkerName: "bounded-admission.worker",
    distWorkerPath: "extensions/memory-core/bounded-admission.worker.js",
    package: {
      name: "@openclaw/memory-core",
      distWorkerPath: "src/memory/bounded-admission.worker.js",
    },
  },
  standingIntents: createPluginRuntimeProcessEntrypoint("memoryStandingIntents", import.meta.url),
  entryOrigins: createPluginRuntimeProcessEntrypoint("memoryEntryOrigins", import.meta.url),
} as const;
