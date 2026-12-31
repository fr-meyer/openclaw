/**
 * Explicit trusted-host entry. Importing it cannot bootstrap the CLI.
 * The calling process supplies its own live authority and owns shutdown.
 */
import type { PromptHost, PublisherHost1212 } from "./caller.mjs";

export async function runPublisherGateway1212(host: PublisherHost1212 | PromptHost): Promise<void> {
  const { runPublisherDeploymentHost1212: run } = await import("./caller.mjs");
  return await run(host);
}
