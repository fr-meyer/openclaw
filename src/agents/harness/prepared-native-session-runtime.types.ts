import type { ModelRef } from "../model-selection.js";
import type { AgentHarness } from "./types.js";

/** Prepared ownership shared with selection without importing model setup execution. */
export type PreparedNativeSessionRuntime = {
  harness: AgentHarness;
  assertCurrent: () => Promise<void>;
} & ({ auth: "native"; modelRef?: ModelRef } | { auth: "host"; modelRef: ModelRef });
