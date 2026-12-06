import { subscribe } from "node:diagnostics_channel";
import fs from "node:fs";
import path from "node:path";
import { isMainThread } from "node:worker_threads";

// Also installed by the existing non-isolated runner used by native gateway plain forks.
const lifecycleDirectory = process.env.OPENCLAW_VITEST_LIFECYCLE_DIRECTORY;
const lifecycleInstalled = Symbol.for("openclaw.test.lifecycleDiagnosticsInstalled");
if (isMainThread && process.send && lifecycleDirectory && !process[lifecycleInstalled]) {
  process[lifecycleInstalled] = true;
  // The outer native watchdog owns this directory, not worker hooks or pool stop.
  // Reserve at most 32 lifetime worker slots, including workers killed during writes.
  let lifecyclePath;
  for (let slot = 1; slot <= 32; slot++) {
    const candidate = path.join(lifecycleDirectory, `${slot}.json`);
    try {
      const fd = fs.openSync(
        candidate,
        fs.constants.O_WRONLY |
          fs.constants.O_CREAT |
          fs.constants.O_EXCL |
          fs.constants.O_NOFOLLOW,
        0o600,
      );
      fs.closeSync(fd);
      lifecyclePath = candidate;
      break;
    } catch (error) {
      if (error?.code !== "EEXIST") break;
    }
  }
  const pendingPhases = new Map();
  const phaseEvents = [];
  let phaseSequence = 0;
  let lastCompletedPhase;
  let lastFailedPhase;
  let phasesTruncated = false;
  if (lifecyclePath) {
    subscribe("openclaw.test.gateway-lifecycle", (value) => {
      try {
        if (
          !value ||
          typeof value !== "object" ||
          typeof value.hook !== "string" ||
          typeof value.owner !== "string" ||
          !/^(?:task|beforeEach|beforeAll|afterEach|afterAll|qa-cleanup|file-teardown)$/u.test(
            value.hook,
          ) ||
          !/^[a-z][a-z0-9 .:-]{0,63}$/u.test(value.owner) ||
          !["begin", "complete", "failed"].includes(value.event)
        ) {
          return;
        }
        if (
          value.hook === "task" &&
          value.owner === "start" &&
          value.event === "begin" &&
          ![...pendingPhases.values()].some((phase) => phase.hook !== "task")
        ) {
          pendingPhases.clear();
          phaseEvents.length = 0;
          lastCompletedPhase = undefined;
          lastFailedPhase = undefined;
        }
        const event = {
          sequence: ++phaseSequence,
          hook: value.hook,
          owner: value.owner,
          event: value.event,
        };
        const key = `${value.hook}:${value.owner}`;
        const previous = pendingPhases.get(key);
        if (value.event === "begin") {
          pendingPhases.set(key, previous ? { ...previous, ambiguous: true } : event);
        } else {
          // A timed-out invocation may finish after a same-label invocation starts.
          // Without changing caller promises, do not pretend either one settled both.
          if (!previous?.ambiguous) pendingPhases.delete(key);
          if (value.event === "complete") lastCompletedPhase = event;
          else lastFailedPhase = event;
        }
        while (pendingPhases.size > 8) {
          pendingPhases.delete(pendingPhases.keys().next().value);
          phasesTruncated = true;
        }
        phaseEvents.push(event);
        if (phaseEvents.length > 16) phaseEvents.shift();
        const receipt = JSON.stringify({
          version: 1,
          workerPid: process.pid,
          enteredWithoutCompletion: [...pendingPhases.values()],
          lastCompletedPhase,
          lastFailedPhase,
          phasesTruncated,
          events: phaseEvents,
        });
        if (Buffer.byteLength(receipt) <= 6_144) {
          const fd = fs.openSync(
            `${lifecyclePath}.tmp`,
            fs.constants.O_WRONLY |
              fs.constants.O_CREAT |
              fs.constants.O_TRUNC |
              fs.constants.O_NOFOLLOW,
            0o600,
          );
          try {
            fs.writeFileSync(fd, receipt);
          } finally {
            fs.closeSync(fd);
          }
          fs.renameSync(`${lifecyclePath}.tmp`, lifecyclePath);
        }
      } catch {
        // A missing/removed report directory or failed observation cannot affect tests.
      }
    });
  }
}

// Loaded before the fork's tests so blocked teardown cannot hide its last synchronous wait.
const reportInstalled = Symbol.for("openclaw.test.forkReportDiagnosticsInstalled");
if (isMainThread && process.send && process.report.directory && !process[reportInstalled]) {
  process[reportInstalled] = true;
  const exitPath = path.join(process.report.directory, "exit-entry.json");
  const exit = process.exit;
  process.exit = function (...args) {
    try {
      fs.writeFileSync(
        exitPath,
        JSON.stringify({ operation: "process.exit", pid: process.pid, enteredAt: Date.now() }),
        { mode: 0o600 },
      );
    } catch {
      // Missing diagnostics must not change exit arguments, listeners, or errors.
    }
    return Reflect.apply(exit, this, args);
  };
  const workers = new Set();
  subscribe("worker_threads", ({ worker }) => {
    workers.add(worker);
    worker.once("exit", () => workers.delete(worker));
  });
  const waitPath = path.join(process.report.directory, "synchronous-wait.json");
  const wait = Atomics.wait;
  Atomics.wait = function (...args) {
    try {
      fs.writeFileSync(
        waitPath,
        JSON.stringify({
          operation: "Atomics.wait",
          startedAt: Date.now(),
          timeoutMs: Number.isFinite(args[3]) ? args[3] : null,
          stack: new Error().stack?.split("\n").slice(1, 9).join("\n"),
        }),
      );
    } catch {
      // Diagnostics cannot change the wait's result or error.
    }
    try {
      return Reflect.apply(wait, this, args);
    } finally {
      try {
        fs.rmSync(waitPath, { force: true });
      } catch {
        // The pool may already have removed its diagnostic directory.
      }
    }
  };
  process.prependListener("SIGQUIT", () => {
    try {
      const handles = process._getActiveHandles();
      fs.writeFileSync(
        path.join(process.report.directory, "active-resources.json"),
        JSON.stringify({
          resources: process.getActiveResourcesInfo().slice(0, 64),
          handles: handles.slice(0, 64).map((handle) => handle.constructor.name),
          children: handles
            .filter((handle) => handle.constructor.name === "ChildProcess")
            .slice(0, 32)
            .map((child) => ({
              pid: child.pid,
              exitCode: child.exitCode,
              signalCode: child.signalCode,
            })),
          workers: [...workers].slice(0, 32).map((worker) => ({ threadId: worker.threadId })),
        }),
      );
    } catch {
      // The parent reports unavailable evidence without interfering with Node's report.
    }
  });
}
