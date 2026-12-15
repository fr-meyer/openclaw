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
  const pendingSpans = new Map();
  const spanEvents = [];
  let spansTruncated = false;
  const nativeLifecycleSpanLabels = new Set([
    "config-rpc.server-start",
    "config-rpc.handle-published",
    "config-rpc.server-close",
    "gateway.close-prelude",
    "gateway.close-prepare",
    "config.snapshot",
    "config.auth",
    "runtime.config",
    "plugins.bootstrap",
    "gateway.kernel-state",
    "gateway.lifecycle",
    "gateway.core-runtime",
    "gateway.request-runtime",
    "gateway.shutdown-runtime-import",
    "gateway.active-work-import",
    "gateway.ws-attach",
    "gateway.ws-imports",
    "http.listen",
    "runtime.post-attach",
    "plugins.runtime-post-bind",
    "post-attach.log",
    "post-attach.system-ca",
    "sidecars.acp.identity-reconcile",
    "sidecars.acp.runtime-ready",
    "sidecars.channel-skip",
    "sidecars.channel-start",
    "sidecars.channels",
    "sidecars.chat-metadata",
    "sidecars.internal-hooks",
    "sidecars.main-session-recovery",
    "sidecars.main-session-recovery-load",
    "sidecars.main-session-recovery-scan",
    "sidecars.model-auth",
    "sidecars.model-runtime",
    "sidecars.plugin-services",
    "sidecars.reply-runtime",
    "sidecars.total",
    "shutdown.connection-dependent-sidecars",
    "shutdown.received-connection-work",
    "shutdown.terminal-sessions",
    "shutdown.gateway-lifetime-sidecars",
    "shutdown.post-ready-sidecars",
    "shutdown.gateway_stop-plugin-hooks",
    "shutdown.gateway-close-prelude",
    "shutdown.late-sidecar-cleanup",
    "shutdown.gateway-close",
    "restart.close.acp-session-manager",
    "restart.close.bundle-runtimes",
    "restart.close.channels",
    "restart.close.config-reloader",
    "restart.close.gmail-watcher",
    "restart.close.http-server",
    "restart.close.plugin-services",
    "restart.close.reply-drain",
    "restart.close.session-end-drain",
    "restart.close.websocket-server",
  ]);

  function span(value) {
    try {
      if (!value || typeof value !== "object") {
        return undefined;
      }
      const { owner, event, spanId, generation, atMs, parentSpanId, targetGeneration } = value;
      if (
        typeof owner !== "string" ||
        owner.length > 64 ||
        !nativeLifecycleSpanLabels.has(owner) ||
        typeof event !== "string" ||
        !["begin", "complete", "failed", "mark"].includes(event) ||
        !Number.isSafeInteger(spanId) ||
        spanId <= 0 ||
        !Number.isSafeInteger(generation) ||
        generation <= 0 ||
        !Number.isSafeInteger(atMs) ||
        atMs < 0 ||
        (parentSpanId !== undefined &&
          (!Number.isSafeInteger(parentSpanId) || parentSpanId <= 0)) ||
        (targetGeneration !== undefined &&
          (!Number.isSafeInteger(targetGeneration) || targetGeneration < 0))
      ) {
        return undefined;
      }
      return {
        owner,
        event,
        spanId,
        generation,
        atMs,
        ...(parentSpanId !== undefined ? { parentSpanId } : {}),
        ...(targetGeneration !== undefined ? { targetGeneration } : {}),
      };
    } catch {
      // Invalid/accessor-backed span metadata is unavailable; retain no unchecked values.
      return undefined;
    }
  }
  if (lifecyclePath) {
    subscribe("openclaw.test.gateway-lifecycle", (value) => {
      try {
        const observedSpan = value?.kind === "span" ? span(value) : undefined;
        if (observedSpan) {
          if (observedSpan.event === "begin") {
            pendingSpans.set(observedSpan.spanId, observedSpan);
          } else if (observedSpan.event !== "mark") {
            pendingSpans.delete(observedSpan.spanId);
          }
          while (pendingSpans.size > 4) {
            pendingSpans.delete(pendingSpans.keys().next().value);
            spansTruncated = true;
          }
          spanEvents.push(observedSpan);
          if (spanEvents.length > 8) {
            spanEvents.shift();
            spansTruncated = true;
          }
        } else {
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
        }
        const snapshot = () =>
          JSON.stringify({
            version: 1,
            workerPid: process.pid,
            enteredWithoutCompletion: [...pendingPhases.values()],
            lastCompletedPhase,
            lastFailedPhase,
            phasesTruncated,
            events: phaseEvents,
            pendingSpans: [...pendingSpans.values()],
            spanEvents,
            spansTruncated,
          });
        let receipt = snapshot();
        // Keep the original 6144-byte file/read cap. Drop only optional span history first.
        while (Buffer.byteLength(receipt) > 6_144 && spanEvents.length) {
          spanEvents.shift();
          spansTruncated = true;
          receipt = snapshot();
        }
        while (Buffer.byteLength(receipt) > 6_144 && pendingSpans.size) {
          pendingSpans.delete(pendingSpans.keys().next().value);
          spansTruncated = true;
          receipt = snapshot();
        }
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
