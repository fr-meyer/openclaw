// Never read the target's argv, environment, executable names, or fd paths.
import {
  closeSync,
  constants,
  fstatSync,
  openSync,
  opendirSync,
  readSync,
  readdirSync,
} from "node:fs";

const rootPid = Number(process.argv[2]);
const maxProcesses = 12;
const maxThreads = 32;
const maxBytes = (process.argv[2] === "--lifecycle" ? 60 : 15) * 1024;
let outputBytes = 0;
let threadCount = 0;

function emit(line) {
  const text = `${line}\n`;
  if (outputBytes + text.length <= maxBytes) {
    outputBytes += text.length;
    process.stdout.write(text);
  }
}

function read(file) {
  let fd;
  try {
    fd = openSync(file, "r");
    const buffer = Buffer.alloc(8192);
    return buffer.toString("utf8", 0, readSync(fd, buffer, 0, buffer.length, 0));
  } catch {
    return undefined;
  } finally {
    if (fd !== undefined) {
      closeSync(fd);
    }
  }
}

function stat(pid, tid) {
  const raw = read(tid ? `/proc/${pid}/task/${tid}/stat` : `/proc/${pid}/stat`);
  if (!raw) {
    return undefined;
  }
  // comm can contain spaces and parentheses; omit it entirely from the result.
  const fields = raw.slice(raw.lastIndexOf(") ") + 2).split(/\s+/u);
  if (!/^[A-Z]$/u.test(fields[0] ?? "") || !/^\d+$/u.test(fields[1] ?? "")) {
    return undefined;
  }
  return { state: fields[0], ppid: Number(fields[1]) };
}

function numericIds(text) {
  return (text?.match(/\b[1-9]\d*\b/gu) ?? []).map(Number).slice(0, maxProcesses);
}

function signals(taskRoot) {
  const raw = read(`${taskRoot}/status`);
  return (
    raw
      ?.split("\n")
      .flatMap((line) => {
        const match = /^(SigPnd|ShdPnd|SigBlk|SigIgn|SigCgt):\s+([0-9a-f]{1,16})$/u.exec(line);
        return match ? [`${match[1]}=${match[2]}`] : [];
      })
      .join(" ") || "signals=unavailable"
  );
}

function waitState(taskRoot) {
  const rawWchan = read(`${taskRoot}/wchan`)?.trim();
  const wchan = rawWchan && /^[\w.]{1,128}$/u.test(rawWchan) ? rawWchan : "unavailable";
  const rawStack = read(`${taskRoot}/stack`);
  const stack = rawStack
    ?.split("\n")
    .flatMap((line) => {
      const match = /^\[<[0-9a-f]+>\]\s+([\w.]+)(?:\+0x[0-9a-f]+\/0x[0-9a-f]+)?(?:\s|$)/u.exec(
        line,
      );
      return match ? [match[1].slice(0, 80)] : [];
    })
    .slice(0, 8)
    .join(",");
  return `wchan=${wchan} stack=${stack || "unavailable"}`;
}

// Only the parent-provided private directory is traversed, through held Linux FDs.
// Raw receipt bytes never reach logs: project only bounded static phase fields.
function emitLifecycleReceipts(directory, identity) {
  let root;
  let entries;
  let captured = 0;
  let visited = 0;
  const hooks = /^(?:task|beforeEach|beforeAll|afterEach|afterAll|qa-cleanup|file-teardown)$/u;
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
  function phase(value) {
    if (
      !value ||
      typeof value !== "object" ||
      !Number.isSafeInteger(value.sequence) ||
      value.sequence < 0 ||
      !hooks.test(value.hook) ||
      typeof value.owner !== "string" ||
      !/^[a-z][a-z0-9 .:-]{0,63}$/u.test(value.owner) ||
      !["begin", "complete", "failed"].includes(value.event)
    ) {
      return undefined;
    }
    return {
      sequence: value.sequence,
      hook: value.hook,
      owner: value.owner,
      event: value.event,
      ...(value.ambiguous === true ? { ambiguous: true } : {}),
    };
  }
  try {
    root = openSync(directory, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
    const info = fstatSync(root);
    if (
      `${info.dev}:${info.ino}` !== identity ||
      !info.isDirectory() ||
      info.uid !== process.getuid() ||
      (info.mode & 0o777) !== 0o700
    ) {
      return;
    }
    entries = opendirSync(`/proc/self/fd/${root}`);
    for (let entry; visited < 64 && captured < 8 && (entry = entries.readSync()); visited++) {
      if (!/^[1-9][0-9]{0,9}\.json$/u.test(entry.name)) {
        continue;
      }
      let fd;
      try {
        fd = openSync(
          `/proc/self/fd/${root}/${entry.name}`,
          constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
        );
        const file = fstatSync(fd);
        if (
          !file.isFile() ||
          file.nlink !== 1 ||
          file.uid !== info.uid ||
          (file.mode & 0o777) !== 0o600 ||
          file.size > 6_144
        ) {
          continue;
        }
        const buffer = Buffer.alloc(6_145);
        const bytes = readSync(fd, buffer, 0, buffer.length, 0);
        if (bytes > 6_144) {
          continue;
        }
        const value = JSON.parse(buffer.toString("utf8", 0, bytes));
        if (value.version !== 1 || !Number.isSafeInteger(value.workerPid) || value.workerPid <= 0) {
          continue;
        }
        const pendingInput = value.pendingSpans;
        const recentInput = value.spanEvents;
        const pendingSpans = Array.isArray(pendingInput)
          ? pendingInput.slice(0, 4).map(span).filter(Boolean)
          : [];
        const spanEvents = Array.isArray(recentInput)
          ? recentInput.slice(-8).map(span).filter(Boolean)
          : [];
        const pendingLoss =
          !Array.isArray(pendingInput) ||
          pendingInput.length > 4 ||
          pendingSpans.length !== Math.min(pendingInput.length, 4);
        const recentLoss =
          !Array.isArray(recentInput) ||
          recentInput.length > 8 ||
          spanEvents.length !== Math.min(recentInput.length, 8);
        const projected = {
          pendingSpans,
          spanEvents,
          spansTruncated: value.spansTruncated === true || pendingLoss || recentLoss,
          enteredWithoutCompletion: Array.isArray(value.enteredWithoutCompletion)
            ? value.enteredWithoutCompletion.slice(0, 8).map(phase).filter(Boolean)
            : [],
          lastCompletedPhase: phase(value.lastCompletedPhase),
          lastFailedPhase: phase(value.lastFailedPhase),
          phasesTruncated: value.phasesTruncated === true,
          events: Array.isArray(value.events)
            ? value.events.slice(-16).map(phase).filter(Boolean)
            : [],
        };
        captured++;
        emit(
          `[vitest] lifecycle receipt slot=${entry.name.slice(0, -5)} pid=${value.workerPid} ` +
            JSON.stringify(projected),
        );
      } catch {
        // A racing rename, partial/corrupt receipt or removed file is unavailable evidence.
      } finally {
        if (fd !== undefined) {
          closeSync(fd);
        }
      }
    }
    emit(`[vitest] lifecycle receipts captured=${captured} visited=${visited} limit=8/64 slots=32`);
  } catch {
    emit("[vitest] lifecycle receipts unavailable");
  } finally {
    entries?.closeSync();
    if (root !== undefined) {
      closeSync(root);
    }
  }
}

if (process.argv[2] === "--lifecycle") {
  emitLifecycleReceipts(process.argv[3], process.argv[4]);
} else if (!Number.isSafeInteger(rootPid) || rootPid <= 0) {
  process.exitCode = 1;
} else {
  emit(`[vitest] fork OS diagnostics: pid=${rootPid}`);
  const ancestors = new Set();
  let ancestor = rootPid;
  while (ancestor > 0 && ancestors.size < 8 && !ancestors.has(ancestor)) {
    ancestors.add(ancestor);
    const info = stat(ancestor);
    emit(
      `ancestry pid=${ancestor} ppid=${info?.ppid ?? "unavailable"} state=${info?.state ?? "unavailable"}`,
    );
    ancestor = info?.ppid ?? 0;
  }

  const pending = [rootPid];
  const seen = new Set();
  while (pending.length && seen.size < maxProcesses) {
    const pid = pending.shift();
    if (seen.has(pid)) {
      continue;
    }
    seen.add(pid);
    const info = stat(pid);
    emit(
      `process pid=${pid} ppid=${info?.ppid ?? "unavailable"} state=${info?.state ?? "unavailable"}`,
    );
    let tids;
    try {
      tids = readdirSync(`/proc/${pid}/task`).filter((tid) => /^[1-9]\d*$/u.test(tid));
    } catch {
      emit(`threads pid=${pid} unavailable`);
      continue;
    }
    for (const tid of tids.slice(0, maxThreads - threadCount)) {
      threadCount += 1;
      const taskRoot = `/proc/${pid}/task/${tid}`;
      const task = stat(pid, tid);
      emit(
        `thread pid=${pid} tid=${tid} state=${task?.state ?? "unavailable"} ${waitState(taskRoot)} ${signals(taskRoot)}`,
      );
      for (const child of numericIds(read(`${taskRoot}/children`))) {
        if (pending.length < maxProcesses && !seen.has(child) && !pending.includes(child)) {
          pending.push(child);
        }
      }
    }
    if (threadCount >= maxThreads) {
      emit(`threads limit=${maxThreads}`);
      break;
    }
  }
  if (pending.length) {
    emit(`processes limit=${maxProcesses}`);
  }
}
