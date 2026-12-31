import type { PromptHost } from "../cli/caller.mjs";
import type { PluginRegistry } from "../plugins/registry-types.js";
import type { PluginServicesHandle } from "../plugins/service-lifecycle.types.js";
import type { prepareGatewayManagedTaskPublisher } from "./managed-task-publisher-lifecycle.js";
import type { GatewayRequestContext } from "./server-methods/shared-types.js";

type Publisher = ReturnType<typeof prepareGatewayManagedTaskPublisher>;
type Startup = Parameters<typeof prepareGatewayManagedTaskPublisher>[0];

export type PromptPublisher = Readonly<{
  ready(registry: PluginRegistry, services: PluginServicesHandle): void;
  enroll(input: unknown): Promise<void>;
  withdraw(): Promise<void>;
  status: string;
  assertServiceReloadAllowed: Publisher["assertServiceReloadAllowed"];
}>;

export declare function prepareOptInPublisher(
  options: Pick<PromptHost, "deployment" | "policy" | "bindEnrolled"> &
    Omit<Startup, "owner" | "operatorContext"> & { context: GatewayRequestContext },
): PromptPublisher;
