import assert from "node:assert/strict";
import { writeSync } from "node:fs";
import type { OpenClawConfig } from "../../../src/config/types.js";
import {
  resolveRuntimeWorkerThreadExecArgv,
  resolveRuntimeWorkerUrl,
} from "../../../src/infra/runtime-worker-url.js";
import {
  resolveTestNodeExecPath,
  spawnNodeEvalSync,
} from "../../../src/test-utils/node-process.js";
import { cleanupSessionStateForTest } from "../../../src/test-utils/session-state-cleanup.js";

/** Cold maintenance needs a real main-thread host, not the unit-support thread pool. */
export async function prepareSessionColdStateInHost(
  config: OpenClawConfig,
  env: NodeJS.ProcessEnv,
): Promise<void> {
  const stateDir = env.OPENCLAW_STATE_DIR;
  assert.ok(stateDir, "Cold-state setup requires its isolated state directory");
  // Release the test thread's actual handles before the process owner admits writers.
  await cleanupSessionStateForTest({ stateDir });
  const resolveHostModule = (sourceWorkerName: string, distWorkerPath: string) =>
    resolveRuntimeWorkerUrl({
      currentModuleUrl: import.meta.url,
      sourceWorkerName,
      distWorkerPath,
    });
  const maintenance = resolveHostModule(
    "../../../src/config/sessions/session-cold-storage",
    "config/sessions/session-cold-storage.js",
  );
  const agents = resolveHostModule(
    "../../../src/state/openclaw-agent-db",
    "state/openclaw-agent-db.js",
  );
  const state = resolveHostModule(
    "../../../src/state/openclaw-state-db",
    "state/openclaw-state-db.js",
  );
  const runtimeArgs = resolveRuntimeWorkerThreadExecArgv(maintenance, resolveTestNodeExecPath());
  const preload = runtimeArgs[1];
  const child = spawnNodeEvalSync(
    `
      import assert from "node:assert/strict";
      import { writeSync } from "node:fs";
      import { isMainThread } from "node:worker_threads";
      assert.equal(isMainThread, true, "Cold maintenance requires a genuine host owner");
      const startedAt = process.hrtime.bigint();
      const mark = (phase) => {
        try {
          const elapsedMs = Math.round(Number(process.hrtime.bigint() - startedAt) / 1e6);
          writeSync(2, "[cold-state-host] " + phase + " " + elapsedMs + "ms\\n");
        } catch {
          // Passive diagnostics must not replace an operation or cleanup failure.
        }
      };
      mark("eval:start");
      mark("import-maintenance:start");
      const { runSessionColdStorageMaintenance } = await import(${JSON.stringify(maintenance.href)});
      mark("import-maintenance:fulfilled");
      mark("import-agents:start");
      const { closeOpenClawAgentDatabasesAsync } = await import(${JSON.stringify(agents.href)});
      mark("import-agents:fulfilled");
      mark("import-state:start");
      const { closeOpenClawStateDatabaseAsync } = await import(${JSON.stringify(state.href)});
      mark("import-state:fulfilled");
      const errors = [];
      mark("maintenance:start");
      try {
        await runSessionColdStorageMaintenance({ config: ${JSON.stringify(config)} });
        mark("maintenance:fulfilled");
      } catch (error) {
        errors.push(error);
        mark("maintenance:rejected");
      }
      // Native agent actors settle before the state authority that lent their admission.
      for (const [phase, close] of [
        ["agent-close", closeOpenClawAgentDatabasesAsync],
        ["state-close", closeOpenClawStateDatabaseAsync],
      ]) {
        mark(phase + ":start");
        try {
          await close();
          mark(phase + ":fulfilled");
        } catch (error) {
          errors.push(error);
          mark(phase + ":rejected");
        }
      }
      if (errors.length) {
        mark("finished:errors");
        throw new AggregateError(errors, "Cold-state host setup or owned cleanup failed");
      }
      mark("finished");
    `,
    {
      env: { ...process.env, ...env },
      imports: preload ? [preload] : [],
      timeout: 30_000,
      maxBuffer: 1024 * 1024,
    },
  );
  if (child.error) {
    // Surface only bounded phase records, never arbitrary child config, paths or database data.
    try {
      const stdout = child.stdout ?? "";
      const stderr = child.stderr ?? "";
      const phases = stderr.match(/^\[cold-state-host\] [a-z:-]{1,40} \d{1,12}ms$/gmu)?.slice(-16);
      writeSync(
        2,
        [
          ...(phases ?? ["[cold-state-host] no eval phase captured"]),
          `[cold-state-host] captured stdoutBytes=${Buffer.byteLength(stdout)} ` +
            `stderrBytes=${Buffer.byteLength(stderr)}`,
          "",
        ].join("\n"),
      );
    } catch {
      // Keep the original spawn error and assertion as the failure even if reporting fails.
    }
  }
  assert.ifError(child.error);
  assert.equal(child.signal, null, child.stderr);
  assert.equal(child.status, 0, child.stderr);
}
