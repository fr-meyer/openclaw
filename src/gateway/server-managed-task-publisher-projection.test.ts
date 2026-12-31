import { expect, it, vi } from "vitest";
import { createUnavailableRuntime } from "../plugins/api-builder.js";
import { createPluginRuntimeResolver } from "../plugins/registry-runtime.js";
import { createPluginRegistryState } from "../plugins/registry-state.js";
import { createPluginRecord } from "../plugins/status.test-helpers.js";
import { continuationPluginId as id } from "../tasks/managed-task-continuations.js";
import type { ManagedTaskService } from "../tasks/managed-task-flow-service.js";

it("projects the private task facade only for the selected full registration without changing the shared runtime", () => {
  const runtime = createUnavailableRuntime("setup-only");
  const selected = createPluginRecord({ id, origin: "config" });
  const unavailable = () => {
    throw new Error("No state authority at registration");
  };
  const admit = vi.fn<ManagedTaskService["admit"]>((record) =>
    record === selected
      ? {
          assertCurrent: unavailable,
          bindSessionAuthority: unavailable,
          execute: unavailable,
          cancel: unavailable,
        }
      : undefined,
  );
  function resolver(activateGlobalSideEffects: boolean) {
    const state = createPluginRegistryState({
      runtime,
      activateGlobalSideEffects,
      hostServices: { managedTasks: { admit } },
      logger: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
    });
    state.registry.plugins.push(selected);
    return createPluginRuntimeResolver(state).resolvePluginRuntime;
  }
  const full = resolver(true);
  expect(Reflect.get(resolver(false)(selected), "tasks")).toBeUndefined();
  expect(Reflect.get(full({ ...selected, enabled: false }), "tasks")).toBeUndefined();
  expect(Reflect.get(full(selected, "tool-discovery"), "tasks")).toBeUndefined();
  expect(admit).not.toHaveBeenCalled();
  expect(Reflect.get(full(selected), "tasks")).toMatchObject({
    authorityVersion: 1,
    availability: { controllerParity: true, canonicalTaskCreate: false, workerLaunch: false },
  });
  expect(Reflect.get(full(selected, "discovery"), "tasks")).toBeUndefined();
  expect(Reflect.get(full({ ...selected }), "tasks")).toBeUndefined();
  expect(Reflect.has(runtime, "tasks")).toBe(false);
});
