import type { PromptHost } from "../cli/caller.mjs";
import type { PluginRegistry } from "../plugins/registry-types.js";
import type { PluginServicesHandle } from "../plugins/service-lifecycle.types.js";
import {
  prepareGatewayManagedTaskPublisher,
  type ManagedTaskPublisherOwner,
} from "./managed-task-publisher-lifecycle.js";
import type { GatewayRequestContext } from "./server-methods/shared-types.js";

type Options = Parameters<typeof prepareGatewayManagedTaskPublisher>[0] & {
  operatorContext: GatewayRequestContext;
  currentServices: () => PluginServicesHandle | null;
};

type Launch = {
  host: PromptHost;
  attached: boolean;
  ready: boolean;
  stop?: () => Promise<void>;
};

// Only a running, trusted CLI call can convey an interactive startup request.
// The owner function itself can never authorize a publisher on an older path.
const launches = new WeakMap<ManagedTaskPublisherOwner, Launch>();

function requireLive(ok: unknown): asserts ok {
  if (!ok) {
    throw new Error("Publisher enrollment requires the original active Gateway launch");
  }
}

export async function runPromptDeployment(
  host: PromptHost,
  run: (owner: ManagedTaskPublisherOwner) => Promise<void>,
): Promise<void> {
  requireLive(host.mode === "prompt" && !("owner" in host) && !host.deployment.signal.aborted);
  const launch: Launch = { host, attached: false, ready: false };
  const owner: ManagedTaskPublisherOwner = () => {
    throw new Error("Publisher needs an explicit operator enrollment");
  };
  launches.set(owner, launch);
  try {
    await run(owner);
    requireLive(launch.attached && launch.ready && launch.stop);
  } finally {
    launches.delete(owner);
    await launch.stop?.();
  }
}

type LaunchedPublisher = ReturnType<typeof prepareGatewayManagedTaskPublisher> &
  (
    | { deferManagedPublisherService?: never; acceptServiceHandle?: never }
    | {
        deferManagedPublisherService: true;
        acceptServiceHandle(handle: PluginServicesHandle | null): void;
      }
  );

export async function prepareLaunchedPublisher(options: Options): Promise<LaunchedPublisher> {
  const launch = launches.get(options.owner);
  if (!launch) {
    return prepareGatewayManagedTaskPublisher(options);
  }
  const { host } = launch;
  const { deployment, policy, bindEnrolled } = host;
  const { operatorContext: context, currentRegistry, currentServices, register } = options;
  requireLive(!launch.attached && !options.inactive && !deployment.signal.aborted);
  launch.attached = true;
  const { prepareOptInPublisher } = await import("./managed-task-publisher-activation.mjs");
  const { bindPromptPublisherInvocation } = await import("./managed-task-publisher-invocation.js");
  requireLive(launches.get(options.owner) === launch && !deployment.signal.aborted);
  let registry: PluginRegistry | undefined;
  let services: PluginServicesHandle | undefined;
  let joined = false;
  let lostService = false;
  let invocation: ReturnType<typeof bindPromptPublisherInvocation> | undefined;
  let retired: Promise<void> | undefined;
  const coordinator = prepareOptInPublisher({
    context,
    policy,
    deployment,
    bindEnrolled,
    config: options.config,
    scheduler: options.scheduler,
    hostServices: options.hostServices,
    currentRegistry,
    inactive: options.inactive,
    register(handle) {
      requireLive(!launch.stop && handle.name === "managed-task-publisher");
      const stop = () => {
        if (retired) {
          return retired;
        }
        const pending = Promise.withResolvers<void>();
        retired = pending.promise;
        const bound = invocation;
        invocation = undefined;
        const drain = async () => {
          try {
            await bound?.withdraw();
          } finally {
            await handle.stop();
          }
        };
        void drain().then(pending.resolve, pending.reject);
        return retired;
      };
      launch.stop = stop;
      register({ name: handle.name, stop });
    },
  });
  const current = () => {
    requireLive(
      !retired &&
        !lostService &&
        !deployment.signal.aborted &&
        launches.get(options.owner) === launch &&
        launch.stop &&
        registry &&
        registry === currentRegistry() &&
        (!services || services === currentServices()),
    );
  };
  return {
    deferManagedPublisherService: true as const,
    acceptServiceHandle(handle: PluginServicesHandle | null) {
      if (!handle) {
        lostService = true;
        services = undefined;
        return;
      }
      requireLive(!joined && !retired && (!services || services === handle));
      services = handle;
      current();
    },
    start(published: PluginRegistry) {
      requireLive(!registry && published);
      registry = published;
      current();
      return Promise.resolve();
    },
    async finish<T>(startup: Promise<T>) {
      try {
        const result = await startup;
        current();
        requireLive(!joined && services && registry);
        coordinator.ready(registry, services);
        current();
        joined = true;
        return result;
      } catch (error) {
        await launch.stop?.();
        throw error;
      }
    },
    release() {
      current();
      requireLive(joined && !launch.ready && coordinator.status === "ready");
      invocation = bindPromptPublisherInvocation({ context, coordinator, intent: host.intent });
      current();
      launch.ready = true;
    },
    assertServiceReloadAllowed: coordinator.assertServiceReloadAllowed,
    stop: coordinator.withdraw,
  };
}
