import { channel } from "node:diagnostics_channel";

const lifecyclePhase = channel("openclaw.test.gateway-lifecycle");

/** Static diagnostic labels only, never test names, paths, configuration or errors. */
export function recordQaGatewayPhase(hook: string, owner: string, event: string): void {
  try {
    lifecyclePhase.publish({ hook, owner, event });
  } catch {
    // Observation must not replace the fixture's result or error.
  }
}

// Fixture cleanup must retain the synchronous owner even when startup rejects.
// Surface diagnostic errors without interpreting them as process liveness.
type StopOptions = { keepTemp?: boolean; preserveToDir?: string };

export async function runQaGatewayFixture<T>(
  body: () => Promise<T>,
  ...cleanups: Array<() => unknown>
): Promise<T> {
  const errors: unknown[] = [];
  recordQaGatewayPhase("qa-cleanup", "qa.phase.0", "begin");
  const bodyResult = (async () => body())();
  // Keep cleanup phases ordered, but never let one failure skip later owners
  // or replace the startup/body error. Callers may settle a phase in parallel.
  let phaseIndex = 0;
  for (const phase of [() => bodyResult, ...cleanups]) {
    const owner = `qa.phase.${phaseIndex++}`;
    if (owner !== "qa.phase.0") {
      recordQaGatewayPhase("qa-cleanup", owner, "begin");
    }
    try {
      await phase();
      recordQaGatewayPhase("qa-cleanup", owner, "complete");
    } catch (error) {
      recordQaGatewayPhase("qa-cleanup", owner, "failed");
      errors.push(error);
    }
  }
  if (errors.length === 1 && errors[0] instanceof Error) {
    throw errors[0];
  }
  if (errors.length > 0) {
    throw new AggregateError(errors, "QA gateway fixture failed");
  }
  return bodyResult;
}

export async function stopQaGatewayFixture(
  owner: {
    stop(options?: StopOptions): Promise<{ errors: unknown[] }>;
  },
  options?: StopOptions,
): Promise<void> {
  const { errors } = await owner.stop(options);
  if (errors.length) {
    throw new AggregateError(errors, "QA gateway fixture cleanup failed");
  }
}
