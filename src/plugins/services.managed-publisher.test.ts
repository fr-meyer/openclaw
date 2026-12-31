import { describe, expect, it, vi } from "vitest";
import { createDeferredCore } from "../shared/deferred.js";
import { PluginInstance } from "./plugin-instance.js";
import {
  createRegistry,
  createServiceRegistration,
  startPluginServices,
} from "./services.test-support.js";
import { createPluginRecord } from "./status.test-helpers.js";

const pluginId = "mergeguez-pr-lifecycle";
const id = "mergeguez-pr-lifecycle-recovery";
const withdraw = { strict: true, pluginIds: new Set([pluginId]) } as const;

function services(start: () => void | Promise<void> = () => {}) {
  const service = { id, start: vi.fn(start), stop: vi.fn<() => void>() };
  const registry = createRegistry([service], pluginId, "config");
  const registration = registry.services[0]!;
  const defer = new Set([pluginId]);
  const open = () => startPluginServices({ registry, config: {}, deferStartForPluginIds: defer });
  return { registry, registration, service, defer, open };
}

describe("cold managed publisher service ownership", () => {
  it("retains ordinary startup and unrelated deferrals", async () => {
    const { service, registry } = services();
    const ordinary = await startPluginServices({ registry, config: {} });
    expect(ordinary.activateDeferred).toBeUndefined();
    expect(service.start).toHaveBeenCalledTimes(1);
    await ordinary.stop();
    expect(service.stop).toHaveBeenCalledTimes(1);
    const unrelated = createRegistry([{ id: "other", start: vi.fn() }], "other", "config");
    const held = await startPluginServices({
      registry: unrelated,
      config: {},
      deferStartForPluginIds: new Set(["other"]),
    });
    expect(held.activateDeferred).toBeUndefined();
    expect(unrelated.services[0]!.service.start).not.toHaveBeenCalled();
    await held.stop();
  });

  it("joins normal startup before enabling one exact owner and leaves other services running", async () => {
    const { registry, registration, service, defer } = services();
    const other = { id: "other", start: vi.fn(), stop: vi.fn() };
    registry.services.push(createServiceRegistration(other, { pluginId: "other" }));
    const handle = await startPluginServices({
      registry,
      config: {},
      deferStartForPluginIds: defer,
      onHandle(initial) {
        expect(initial.activateDeferred).toBeUndefined();
      },
    });
    expect(other.start).toHaveBeenCalledTimes(1);
    expect(service.start).not.toHaveBeenCalled();
    const check = vi.fn<() => void>();
    await expect(handle.activateDeferred!({ ...registration }, check)).rejects.toThrow(
      "unavailable",
    );
    expect(check).not.toHaveBeenCalled();
    await handle.activateDeferred!(registration, check);
    expect(check).toHaveBeenCalled();
    await expect(handle.activateDeferred!(registration, check)).rejects.toThrow("unavailable");
    await expect(handle.reload({}, new Set([id]))).rejects.toThrow("cold Gateway restart");
    expect(service.start).toHaveBeenCalledTimes(1);
    await handle.stop(withdraw);
    expect(service.stop).toHaveBeenCalledTimes(1);
    expect(other.stop).not.toHaveBeenCalled();
    await handle.stop();
    expect(service.stop).toHaveBeenCalledTimes(1);
    expect(other.stop).toHaveBeenCalledTimes(1);
  });

  it("joins pending startup when the selected owner is withdrawn", async () => {
    const entered = createDeferredCore();
    const release = createDeferredCore();
    const { service, registration, open } = services(async () => {
      entered.resolve();
      await release.promise;
    });
    const handle = await open();
    const pending = handle.activateDeferred!(registration, () => {});
    const denied = expect(pending).rejects.toThrow("no longer current");
    await entered.promise;
    await expect(handle.activateDeferred!(registration, () => {})).rejects.toThrow("unavailable");
    const stopping = handle.stop(withdraw);
    await Promise.resolve();
    expect(service.stop).not.toHaveBeenCalled();
    release.resolve();
    await Promise.all([denied, stopping]);
    expect(service.stop).toHaveBeenCalledTimes(1);
    await handle.stop();
  });

  it("blocks competing handles, ownership transfer and a closed owner", async () => {
    const { registry, registration, service, open } = services();
    const handle = await open();
    await expect(open()).rejects.toThrow("cold Gateway restart");
    await expect(startPluginServices({ registry, config: {}, previous: handle })).rejects.toThrow(
      "cold Gateway restart",
    );
    await handle.stop();
    await expect(handle.activateDeferred!(registration, () => {})).rejects.toThrow(
      "no longer current",
    );
    expect(service.start).not.toHaveBeenCalled();
  });

  it("rejects duplicate declarations and registration drift", async () => {
    const duplicate = services();
    duplicate.registry.services.push({ ...duplicate.registration });
    await expect(duplicate.open()).rejects.toThrow("unclaimed");
    const { registry, registration, service, open } = services();
    const handle = await open();
    registry.services = [{ ...registration }];
    await expect(handle.activateDeferred!(registration, () => {})).rejects.toThrow(
      "no longer current",
    );
    expect(service.start).not.toHaveBeenCalled();
    await handle.stop();
  });

  it("retains cleanup of a failed start and refuses replay", async () => {
    const { registration, service, open } = services(() => {
      throw new Error("synthetic failure");
    });
    const handle = await open();
    await expect(handle.activateDeferred!(registration, () => {})).rejects.toThrow(
      "failed to start",
    );
    await expect(handle.activateDeferred!(registration, () => {})).rejects.toThrow("unavailable");
    await handle.stop();
    expect(service.start).toHaveBeenCalledTimes(1);
    expect(service.stop).toHaveBeenCalledTimes(1);
  });

  it("joins the original stop when admission changes inside the start", async () => {
    let current = true;
    const { registration, service, open } = services(() => {
      current = false;
    });
    const handle = await open();
    await expect(
      handle.activateDeferred!(registration, () => {
        if (!current) {
          throw new Error("synthetic withdrawal");
        }
      }),
    ).rejects.toThrow("synthetic withdrawal");
    expect(service.stop).toHaveBeenCalledTimes(1);
    await handle.stop();
  });

  it("never starts if the original registration is already attached", async () => {
    const { registry, service, open } = services();
    const normal = await startPluginServices({ registry, config: {} });
    await expect(open()).rejects.toThrow("unclaimed");
    expect(service.start).toHaveBeenCalledTimes(1);
    await normal.stop();
  });

  it("starts a native instance with no optional stop hook and joins its retirement", async () => {
    const { registry, registration, open } = services();
    const record = createPluginRecord({ id: pluginId });
    registry.plugins.push(record);
    const instance = new PluginInstance(record.id, { record, registry });
    const start = vi.fn<() => void>();
    registration.service = instance.wrap({ id, start });
    const handle = await open();
    try {
      await handle.activateDeferred!(registration, () => {});
      expect(start).toHaveBeenCalledTimes(1);
    } finally {
      await handle.stop(withdraw);
      await handle.stop();
      await instance.dispose();
    }
  });

  it("does not run a substituted cleanup hook", async () => {
    const { registration, service, open } = services();
    const original = service.stop;
    const substitute = vi.fn<() => void>();
    const handle = await open();
    service.stop = substitute;
    await expect(handle.activateDeferred!(registration, () => {})).rejects.toThrow(
      "no longer current",
    );
    expect(service.start).not.toHaveBeenCalled();
    expect(original).not.toHaveBeenCalled();
    expect(substitute).not.toHaveBeenCalled();
    await handle.stop();
  });
});
