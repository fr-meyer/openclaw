import { expect, it, vi } from "vitest";
import { rollbackPluginConstruction } from "./registry-contributions.js";
import { createEmptyPluginRegistry } from "./registry-empty.js";
import {
  isPluginRegistryRecordSetAdmitting,
  markPluginRecordBorrowed,
} from "./registry-lifecycle.js";
import { createPluginRecord } from "./status.test-helpers.js";

function failedRollback() {
  const failed = createPluginRecord({ id: "failed" });
  const sibling = createPluginRecord({ id: "sibling" });
  const registry = createEmptyPluginRegistry();
  for (const [index, record] of [failed, sibling, failed].entries()) {
    const id = "wire-" + index;
    const entry: (typeof registry.channels)[number] = {
      pluginId: record.id,
      source: record.source,
      plugin: {
        id,
        meta: { id, label: id, selectionLabel: id, docsPath: "/" + id, blurb: id },
        capabilities: { chatTypes: ["direct"] },
        config: { listAccountIds: () => [], resolveAccount: () => ({}) },
      },
    };
    registry.channels.push(entry);
    registry.channelSetups.push({ ...entry, enabled: true });
  }
  registry.plugins.push(failed, sibling);
  const error = new Error("rollback interrupted");
  const rollbackPluginGlobalSideEffects = vi.fn(() => {
    throw error;
  });
  return { failed, error, builder: { registry, rollbackPluginGlobalSideEffects } };
}

it("detaches only the failed owner's channel and setup views without rerunning cleanup", () => {
  const { failed, error, builder } = failedRollback();
  const { registry } = builder;
  const { channels, channelSetups } = registry;
  const sibling = channels[1];
  const setup = channelSetups[1];
  expect(isPluginRegistryRecordSetAdmitting(registry)).toBe(true);
  expect(() => rollbackPluginConstruction(builder, failed)).toThrow(error);
  expect(builder.rollbackPluginGlobalSideEffects).toHaveBeenCalledExactlyOnceWith(
    failed.id,
    failed,
  );
  expect(isPluginRegistryRecordSetAdmitting(registry)).toBe(false);
  expect(registry.channels).toBe(channels);
  expect(registry.channelSetups).toBe(channelSetups);
  expect(channels).toEqual([sibling]);
  expect(channelSetups).toEqual([setup]);
});

it("leaves borrowed channel views and their owner untouched when cleanup throws", () => {
  const { failed, error, builder } = failedRollback();
  const { registry } = builder;
  markPluginRecordBorrowed(registry, failed);
  expect(() => rollbackPluginConstruction(builder, failed)).toThrow(error);
  expect(isPluginRegistryRecordSetAdmitting(registry)).toBe(true);
  expect(registry.channels).toHaveLength(3);
  expect(registry.channelSetups).toHaveLength(3);
});

it("does not remove a retained registration when another record shadows its id", () => {
  const { failed, error, builder } = failedRollback();
  const shadow = createPluginRecord({ id: failed.id, status: "disabled", enabled: false });
  builder.registry.plugins.push(shadow);
  expect(() => rollbackPluginConstruction(builder, shadow)).toThrow(error);
  expect(isPluginRegistryRecordSetAdmitting(builder.registry)).toBe(true);
  expect(builder.registry.channels).toHaveLength(3);
  expect(builder.registry.channelSetups).toHaveLength(3);
});

it("retains both errors and still detaches setup entries if channel removal fails", () => {
  const { failed, error, builder } = failedRollback();
  Object.freeze(builder.registry.channels);
  const invoke = () => rollbackPluginConstruction(builder, failed);
  expect(invoke).toThrow(
    expect.objectContaining({
      cause: error,
      errors: [error, expect.any(TypeError)],
    }),
  );
  expect(builder.rollbackPluginGlobalSideEffects).toHaveBeenCalledTimes(1);
  expect(isPluginRegistryRecordSetAdmitting(builder.registry)).toBe(false);
  expect(builder.registry.channelSetups.map((entry) => entry.pluginId)).toEqual(["sibling"]);
});
