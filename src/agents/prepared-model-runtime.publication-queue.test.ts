import { expect, test } from "vitest";
import {
  createSqliteReadOnlyWorkerScope,
  readOnlyWorkerScope,
} from "../infra/sqlite-readonly-worker-context.js";
import { PreparedModelRuntimePublicationSupersededError } from "./prepared-model-runtime.errors.js";
import { PreparedModelRuntimePublicationQueue } from "./prepared-model-runtime.publication-queue.js";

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
