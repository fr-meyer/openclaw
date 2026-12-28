import { expect, test, vi } from "vitest";
import {
  createSqliteReadOnlyWorkerScope,
  readOnlyWorkerScope,
} from "../infra/sqlite-readonly-worker-context.js";
import { PreparedModelRuntimePublicationSupersededError } from "./prepared-model-runtime.errors.js";
import { PreparedModelRuntimePublicationQueue } from "./prepared-model-runtime.publication-queue.js";
import { PreparedModelRuntimeStartup } from "./prepared-model-runtime.startup.js";

test("queued model publication does not inherit the caller's temporary SQLite readers", async () => {
  const queue = new PreparedModelRuntimePublicationQueue();
  const readers = createSqliteReadOnlyWorkerScope();
  const unblock = Promise.withResolvers<void>();
  const first = queue.enqueue(() => unblock.promise);
  const publication = readers.run(() => {
    const callerScope = readOnlyWorkerScope.getStore();
    expect(callerScope).toBeDefined();
    const work = queue.enqueue(async () => {
      expect(readOnlyWorkerScope.getStore()).toBeUndefined();
    });
    expect(readOnlyWorkerScope.getStore()).toBe(callerScope);
    return work;
  });
  try {
    await readers.close();
  } finally {
    unblock.resolve();
    await Promise.all([first, publication, queue.settle()]);
  }
});

test("rejects a joined refresh that loses its claim before publication completes", async () => {
  const queue = new PreparedModelRuntimePublicationQueue();
  const publication = Promise.withResolvers<void>();
  let isCurrent = true;
  const joined = queue.complete(publication.promise, () => isCurrent, {
    joinSupersedingPublication: true,
  });
  const rejected = expect(joined).rejects.toBeInstanceOf(
    PreparedModelRuntimePublicationSupersededError,
  );

  isCurrent = false;
  publication.resolve();
  await rejected;
});

test("ends superseded startup's foreground wait while its successor is pending", async () => {
  const queue = new PreparedModelRuntimePublicationQueue();
  const initial = Promise.withResolvers<void>();
  const successor = Promise.withResolvers<void>();
  const startupGate = Promise.withResolvers<void>();
  const replacement = {
    ...startupGate,
    gateId: Symbol("fixture-startup"),
    degraded: false,
    resolve: vi.fn(startupGate.resolve),
  };
  let isStartupCurrent = true;
  const onDegraded = vi.fn();
  const publish = vi.fn();
  const warn = vi.fn();
  const startup = new PreparedModelRuntimeStartup({
    replacement,
    owners: () => [],
    isCurrent: () => isStartupCurrent,
    timeoutMs: 120_000,
    publish,
    onDegraded,
    warn,
  });
  const foregroundFinished = vi.fn();
  const successorFinished = vi.fn();
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  try {
    const foreground = queue.complete(
      initial.promise,
      () => isStartupCurrent,
      { joinSupersedingPublication: true },
      startup,
    );
    void foreground.then(foregroundFinished, foregroundFinished);
    await vi.advanceTimersByTimeAsync(1_000);

    isStartupCurrent = false;
    queue.admit(successor.promise, () => true);
    void successor.promise.then(successorFinished);
    initial.reject(new PreparedModelRuntimePublicationSupersededError("fixture replaced"));
    await vi.advanceTimersByTimeAsync(118_999);
    expect(foregroundFinished).not.toHaveBeenCalled();

    await vi.advanceTimersByTimeAsync(1);
    expect(foregroundFinished).toHaveBeenCalledExactlyOnceWith(undefined);
    await expect(foreground).resolves.toBeUndefined();
    expect(successorFinished).not.toHaveBeenCalled();
    expect(replacement.degraded).toBe(false);
    expect(replacement.resolve).not.toHaveBeenCalled();
    expect(onDegraded).not.toHaveBeenCalled();
    expect(publish).not.toHaveBeenCalled();
    expect(warn).not.toHaveBeenCalled();

    successor.resolve();
    await successor.promise;
    expect(successorFinished).toHaveBeenCalledOnce();
  } finally {
    initial.resolve();
    successor.resolve();
    startupGate.resolve();
    await queue.settle();
    vi.useRealTimers();
  }
});
