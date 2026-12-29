import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { setImmediate as nextTurn } from "node:timers/promises";
import { expect, it, vi } from "vitest";
import { createDeferredCore } from "../shared/deferred.js";
import { pluginHttpRouteChanges } from "./http-route-owner.js";
import { createPluginCache, retirePluginCache, withPluginCache } from "./plugin-cache.js";
import { getPluginInstance } from "./plugin-instance-scope.js";
import { PluginRegistryInspectionResources } from "./registry-inspection-resources.js";
import {
  markPluginRecordBorrowed,
  markPluginRegistryActive,
  markPluginRegistryRetired,
} from "./registry-lifecycle.js";
import { createTestPluginRegistry } from "./registry-runtime.test-helpers.js";
import { createPluginRecord } from "./status.test-helpers.js";

function createOwner() {
  const cache = createPluginCache();
  const builder = withPluginCache(cache, () => createTestPluginRegistry());
  const record = createPluginRecord({ id: "failed" });
  const api = builder.createApi(record, { config: {} });
  // A failed registration may not have been added to registry.plugins yet.
  const instance = getPluginInstance(record)!;
  const error = new Error("route notification failed");
  const notify = vi.fn(() => {
    throw error;
  });
  const rollback = (target = builder) => {
    notify.mockClear();
    const previous = pluginHttpRouteChanges.onChange;
    try {
      pluginHttpRouteChanges.onChange = notify;
      expect(() => target.rollbackPluginGlobalSideEffects(record.id, record)).toThrow(error);
    } finally {
      pluginHttpRouteChanges.onChange = previous;
    }
    expect(notify).toHaveBeenCalledOnce();
  };
  return { cache, builder, record, api, instance, rollback, error };
}

it.each([false, true])(
  "joins interrupted rollback before releasing the cache (cleanup failure: %s)",
  async (fails) => {
    const { cache, api, instance, rollback } = createOwner();
    const db = new DatabaseSync(":memory:");
    const finish = createDeferredCore();
    const failure = new Error("cleanup after interruption failed");
    const close = vi.fn(async () => {
      await finish.promise;
      db.close();
      if (fails) {
        throw failure;
      }
    });
    assert(api.lifecycle.onDispose, "Expected a disposal hook on the registration API");
    api.lifecycle.onDispose(close);
    try {
      rollback();
      let settled = false;
      const retirement = retirePluginCache(cache, undefined, { waitForSettlement: true });
      const markSettled = () => {
        settled = true;
      };
      void retirement.then(markSettled, markSettled);
      await nextTurn();
      expect(settled).toBe(false);
      expect(close).toHaveBeenCalledOnce();
      expect(db.isOpen).toBe(true);
      finish.resolve();
      const result = await retirement;
      expect(result.failures.map((entry) => entry.error)).toEqual(fails ? [failure] : []);
      expect(close).toHaveBeenCalledOnce();
      expect(db.isOpen).toBe(false);
    } finally {
      finish.resolve();
      await instance.dispose();
      await retirePluginCache(cache);
      if (db.isOpen) {
        db.close();
      }
    }
  },
);

it("waits for inspection work and its disposer before retiring a failed instance", async () => {
  const { cache, builder, record, api, instance, rollback } = createOwner();
  const order: string[] = [];
  const pending = createDeferredCore();
  const inspection = new PluginRegistryInspectionResources(async () => {
    order.push("release");
  });
  inspection.attach(builder.registry);
  inspection.trackRegistration(pending.promise);
  inspection.register(record.id, {
    id: "fixture",
    dispose: () => {
      order.push("registration");
    },
  });
  assert(api.lifecycle.onDispose, "Expected a disposal hook on the registration API");
  api.lifecycle.onDispose(() => {
    order.push("instance");
  });
  try {
    rollback();
    await nextTurn();
    expect(order).toEqual([]);
    pending.resolve();
    await nextTurn();
    expect(order).toEqual(["registration", "instance"]);
    await inspection.release();
    expect(order).toEqual(["registration", "instance", "release"]);
  } finally {
    pending.resolve();
    await inspection.release();
    await instance.dispose();
    await retirePluginCache(cache);
  }
});

it.each(["borrowed", "published", "other registry", "ambiguous id"] as const)(
  "does not start fallback disposal for %s",
  async (kind) => {
    const { cache, builder, record, api, instance, rollback } = createOwner();
    const registry = builder.registry;
    const close = vi.fn();
    assert(api.lifecycle.onDispose, "Expected a disposal hook on the registration API");
    api.lifecycle.onDispose(close);
    try {
      if (kind === "published") {
        markPluginRegistryActive(registry);
      } else if (kind === "borrowed") {
        markPluginRecordBorrowed(registry, record);
      } else if (kind === "ambiguous id") {
        registry.plugins.push(createPluginRecord({ id: record.id, status: "loaded" }));
      }
      rollback(
        kind === "other registry"
          ? withPluginCache(cache, () => createTestPluginRegistry())
          : builder,
      );
      await nextTurn();
      expect(instance.disposing).toBe(false);
      expect(close).not.toHaveBeenCalled();
    } finally {
      markPluginRegistryRetired(registry);
      await instance.dispose();
      await retirePluginCache(cache);
    }
  },
);

it("joins repeated retirement without disposing a distinct loaded sibling", async () => {
  const { cache, builder, api, instance, rollback } = createOwner();
  const sibling = createPluginRecord({ id: "sibling", status: "loaded" });
  const siblingApi = builder.createApi(sibling, { config: {} });
  builder.registry.plugins.push(sibling);
  const closeSibling = vi.fn();
  assert(siblingApi.lifecycle.onDispose, "Expected a disposal hook on the registration API");
  siblingApi.lifecycle.onDispose(closeSibling);
  const pending = createDeferredCore();
  const close = vi.fn(() => pending.promise);
  assert(api.lifecycle.onDispose, "Expected a disposal hook on the registration API");
  api.lifecycle.onDispose(close);
  try {
    rollback();
    rollback();
    await nextTurn();
    expect(close).toHaveBeenCalledOnce();
    expect(closeSibling).not.toHaveBeenCalled();
    pending.resolve();
    await retirePluginCache(cache, undefined, { waitForSettlement: true });
    expect(close).toHaveBeenCalledOnce();
    expect(closeSibling).not.toHaveBeenCalled();
  } finally {
    pending.resolve();
    await instance.dispose();
    await getPluginInstance(sibling)?.dispose();
    await retirePluginCache(cache);
  }
});

it("retains both errors when the inspection cannot accept rollback", async () => {
  const { cache, builder, record, instance, error } = createOwner();
  const failure = new Error("inspection rollback rejected");
  const inspection = new PluginRegistryInspectionResources(async () => {});
  inspection.attach(builder.registry);
  const previous = pluginHttpRouteChanges.onChange;
  const spy = vi.spyOn(inspection, "rollback").mockImplementation(() => {
    throw failure;
  });
  pluginHttpRouteChanges.onChange = () => {
    throw error;
  };
  try {
    let caught: unknown;
    try {
      builder.rollbackPluginGlobalSideEffects(record.id, record);
    } catch (cause) {
      caught = cause;
    }
    expect(caught).toBeInstanceOf(AggregateError);
    if (caught instanceof AggregateError) {
      expect(caught.cause).toBe(error);
      expect(caught.errors).toHaveLength(2);
      expect(caught.errors[0]).toBe(error);
      expect(caught.errors[1]).toBe(failure);
    }
  } finally {
    pluginHttpRouteChanges.onChange = previous;
    spy.mockRestore();
    await inspection.release();
    await instance.dispose();
    await retirePluginCache(cache);
  }
});
