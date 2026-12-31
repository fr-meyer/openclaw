import { beforeEach, describe, expect, it, vi } from "vitest";
import type { PromptHost } from "../cli/caller.mjs";
import type { PluginRegistry } from "../plugins/registry-types.js";
import type { PluginServicesHandle } from "../plugins/service-lifecycle.types.js";
import type { ManagedTaskPublisherOwner } from "./managed-task-publisher-lifecycle.js";
import { prepareLaunchedPublisher, runPromptDeployment } from "./managed-task-publisher-prompt.js";

const hooks = vi.hoisted(() => ({
  ready: vi.fn(),
  bind: vi.fn(),
  stop: vi.fn(async () => {}),
  withdrawal: vi.fn(async () => {}),
  enroll: vi.fn(),
  reload: vi.fn(),
  existing: vi.fn(),
}));
// mock-isolation: Exercise startup ordering without installing a real operator prompt.
vi.mock("./managed-task-publisher-activation.mjs", () => ({
  prepareOptInPublisher({ register }: { register: (handle: unknown) => void }) {
    register({ name: "managed-task-publisher", stop: hooks.stop });
    return {
      status: "ready",
      ready: hooks.ready,
      enroll: hooks.enroll,
      withdraw: hooks.stop,
      assertServiceReloadAllowed: hooks.reload,
    };
  },
}));
// mock-isolation: Keep admission and its per-process operator bindings outside this fixture.
vi.mock("./managed-task-publisher-invocation.js", () => ({
  bindPromptPublisherInvocation(input: unknown) {
    hooks.bind(input);
    return { withdraw: hooks.withdrawal };
  },
}));
// mock-isolation: Record the legacy path without launching real publisher services.
vi.mock("./managed-task-publisher-lifecycle.js", () => ({
  prepareGatewayManagedTaskPublisher: hooks.existing,
}));

function fixture() {
  const abort = new AbortController();
  const registry = {} as PluginRegistry;
  const handle = {} as PluginServicesHandle;
  const host = {
    mode: "prompt",
    deployment: { signal: abort.signal },
    intent: Object.freeze({}),
  } as unknown as PromptHost;
  let active: PluginServicesHandle | null = handle;
  let stop: (() => Promise<void>) | undefined;
  const options = (owner: ManagedTaskPublisherOwner) =>
    ({
      owner,
      operatorContext: {},
      config: {},
      scheduler: {},
      hostServices: {},
      inactive: false,
      currentRegistry: () => registry,
      currentServices: () => active,
      register(item: { stop: () => Promise<void> }) {
        stop = item.stop;
      },
    }) as unknown as Parameters<typeof prepareLaunchedPublisher>[0];
  async function start(owner: ManagedTaskPublisherOwner) {
    const selected = await prepareLaunchedPublisher(options(owner));
    if (selected.deferManagedPublisherService !== true) {
      throw new Error("Interactive publisher not selected");
    }
    await selected.start(registry);
    return selected;
  }
  return {
    host,
    handle,
    registry,
    options,
    start,
    abort,
    stop: () => stop?.(),
    replace() {
      active = {} as PluginServicesHandle;
    },
  };
}
describe("interactive publisher startup", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });
  it("preserves the existing cold owner path", async () => {
    const x = fixture();
    const opts = x.options(() => {
      throw new Error("unused");
    });
    await prepareLaunchedPublisher(opts);
    expect(hooks.existing).toHaveBeenCalledWith(opts);
    expect(hooks.bind).not.toHaveBeenCalled();
  });
  it("starts paused after ordinary services have joined", async () => {
    const x = fixture();
    await runPromptDeployment(x.host, async (owner) => {
      expect(() => owner({})).toThrow("explicit operator");
      const p = await x.start(owner);
      expect(p.deferManagedPublisherService).toBe(true);
      p.acceptServiceHandle(x.handle);
      const startup = Promise.withResolvers<number>();
      const pending = p.finish(startup.promise);
      expect(hooks.ready).not.toHaveBeenCalled();
      expect(() => p.release()).toThrow();
      startup.resolve(17);
      await expect(pending).resolves.toBe(17);
      expect(hooks.ready).toHaveBeenCalledWith(x.registry, x.handle);
      expect(hooks.bind).not.toHaveBeenCalled();
      p.release();
      expect(hooks.bind).toHaveBeenCalledWith(expect.objectContaining({ intent: x.host.intent }));
      expect(() => p.release()).toThrow();
      expect(hooks.enroll).not.toHaveBeenCalled();
      await Promise.all([x.stop(), x.stop()]);
    });
    expect(hooks.stop).toHaveBeenCalledTimes(1);
    expect(hooks.withdrawal).toHaveBeenCalledTimes(1);
  });
  it.each(["missing", "changed", "lost", "replaced", "failed"] as const)(
    "refuses %s services and joins cleanup",
    async (mode) => {
      const x = fixture();
      await expect(
        runPromptDeployment(x.host, async (owner) => {
          const p = await x.start(owner);
          if (mode !== "missing") {
            p.acceptServiceHandle(x.handle);
          }
          if (mode === "changed") {
            p.acceptServiceHandle({} as PluginServicesHandle);
          }
          if (mode === "lost") {
            p.acceptServiceHandle(null);
          }
          if (mode === "replaced") {
            x.replace();
          }
          await p.finish(
            mode === "failed" ? Promise.reject(new Error("failed")) : Promise.resolve(),
          );
          p.release();
        }),
      ).rejects.toThrow();
      expect(hooks.stop).toHaveBeenCalledTimes(1);
      expect(hooks.bind).not.toHaveBeenCalled();
      expect(hooks.enroll).not.toHaveBeenCalled();
    },
  );
  it("does not retain the earlier launch across restart", async () => {
    for (let n = 0; n < 2; n++) {
      const x = fixture();
      await runPromptDeployment(x.host, async (owner) => {
        const p = await x.start(owner);
        p.acceptServiceHandle(x.handle);
        await p.finish(Promise.resolve());
        p.release();
        expect(hooks.enroll).not.toHaveBeenCalled();
        await expect(prepareLaunchedPublisher(x.options(owner))).rejects.toThrow();
      });
      expect(hooks.withdrawal).toHaveBeenCalledTimes(n + 1);
    }
    expect(hooks.bind).toHaveBeenCalledTimes(2);
    expect(hooks.stop).toHaveBeenCalledTimes(2);
  });
  it("refuses a withdrawn deployment before readiness", async () => {
    const x = fixture();
    await expect(
      runPromptDeployment(x.host, async (owner) => {
        const p = await x.start(owner);
        p.acceptServiceHandle(x.handle);
        await p.finish(Promise.resolve());
        x.abort.abort();
        p.release();
      }),
    ).rejects.toThrow();
    expect(hooks.stop).toHaveBeenCalledTimes(1);
    expect(hooks.bind).not.toHaveBeenCalled();
  });
  it("refuses CLI completion without a paired Gateway", async () => {
    await expect(runPromptDeployment(fixture().host, async () => {})).rejects.toThrow();
    expect(hooks.bind).not.toHaveBeenCalled();
  });
});
