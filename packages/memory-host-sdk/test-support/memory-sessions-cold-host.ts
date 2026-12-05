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
  diagnosticCase?: "worker-projection" | "owned-no-restore",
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
  const spawnStartedAt = process.hrtime.bigint();
  const child = spawnNodeEvalSync(
    `
      import assert from "node:assert/strict";
      import { channel } from "node:diagnostics_channel";
      import { writeSync } from "node:fs";
      import { isMainThread } from "node:worker_threads";
      assert.equal(isMainThread, true, "Cold maintenance requires a genuine host owner");
      const startedAt = process.hrtime.bigint();
      const mark = (phase, count) => {
        try {
          const elapsedMs = Math.round(Number(process.hrtime.bigint() - startedAt) / 1e6);
          const suffix = count === undefined ? "" : " count=" + count;
          writeSync(2, "[cold-state-host] " + phase + " " + elapsedMs + "ms" + suffix + "\\n");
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
      const phaseChannel = channel("openclaw.internal.cold-host.phase");
      const allowedPhases = new Set(["configured-stores:start","configured-stores:settled","archive-batch:start","archive-batch:settled","dependent-drain:start","dependent-drain:settled","native-retire:start","native-retire:settled","pending-opens:start","pending-opens:settled","wal-stop:start","wal-stop:settled","native-close:start","native-close:settled","archive-fifo:request","archive-fifo:admitted","prepare-life:request","prepare-life:settled","prepare-worker:create-start","prepare-worker:created","prepare-worker:reply","prepare-worker:exit","mutation:start","mutation:settled","mutation-write:request","mutation-write:admitted","mutation-worker:create-start","mutation-worker:created","mutation-worker:exit","mutation-worker:fulfilled","mutation-worker:rejected","mutation-pages:start","mutation-pages:settled","mutation-release:start","mutation-release:settled","state-tail:queued","state-tail:admitted","state-ordinary:start","state-ordinary:settled","state-after:start","state-after:settled","state-worker:start","state-worker:settled","state-wal:start","state-wal:settled","state-native:start","state-native:settled","state-handle:start","state-handle:settled","prepare-worker:queued","prepare-worker:admitted","mutation-worker:queued","mutation-worker:admitted","state-checkpoint:start","state-checkpoint:settled"]);
      let nestedRecords = 0;
      const observe = (message) => {
        try {
          if (!message || typeof message !== "object" || !allowedPhases.has(message.phase)) {
            return;
          }
          const count = message.count;
          if (count !== undefined && (!Number.isSafeInteger(count) || count < 0)) {
            return;
          }
          if (nestedRecords < 96) {
            nestedRecords++;
            mark("nested:" + message.phase, count === undefined ? undefined : Math.min(count, 999999));
          } else if (nestedRecords === 96) {
            nestedRecords++;
            mark("nested:truncated");
          }
        } catch {
          // Node defers thrown subscriber errors; this owned callback must never throw.
        }
      };
      try {
        phaseChannel.subscribe(observe);
      } catch {
        // An unavailable observer must not prevent real maintenance or cleanup.
      }
      try {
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
      } finally {
        try {
          phaseChannel.unsubscribe(observe);
        } catch {
          // Observer cleanup cannot replace the original operation or aggregate error.
        }
      }
    `,
    {
      env: { ...process.env, ...env },
      imports: preload ? [preload] : [],
      timeout: 30_000,
      maxBuffer: 1024 * 1024,
    },
  );
  const spawnFinishedAt = process.hrtime.bigint();
  if (child.error) {
    // Surface only bounded phase records, never arbitrary child config, paths or database data.
    try {
      const safeCase =
        diagnosticCase === "worker-projection" || diagnosticCase === "owned-no-restore"
          ? diagnosticCase
          : "unknown";
      const prefix = `[cold-state-host] case=${safeCase} `;
      const spawnElapsedMs = Math.round(Number(spawnFinishedAt - spawnStartedAt) / 1e6);
      const stdout = child.stdout ?? "";
      const stderr = child.stderr ?? "";
      const phases = stderr
        .match(/^\[cold-state-host\] [a-z:-]{1,40} \d{1,12}ms(?: count=\d{1,6})?$/gmu)
        ?.slice(-112)
        .map((line) => prefix + line.slice("[cold-state-host] ".length));
      writeSync(
        2,
        [
          ...(phases ?? [prefix + "no eval phase captured"]),
          prefix +
            `captured stdoutBytes=${Buffer.byteLength(stdout)} ` +
            `stderrBytes=${Buffer.byteLength(stderr)} spawnElapsedMs=${spawnElapsedMs}`,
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
