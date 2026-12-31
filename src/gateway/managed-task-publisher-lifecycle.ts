import { addAbortListener } from "node:events";
import type { OpenClawConfig } from "../config/types.openclaw.js";
import {
  capturePluginRegistryLifecycleEpoch,
  capturePluginRegistryLifecycleSignal,
} from "../plugins/registry-lifecycle.js";
import type { PluginRegistry, PluginRegistryParams } from "../plugins/registry-types.js";
import {
  bindPublisherAuthorization,
  type PublisherAuthorization,
} from "./managed-task-publisher-admission.js";
import { createVerifiedManagedTaskPublisher } from "./managed-task-publisher-selection.js";
import type { OperatorAdmissionContext } from "./operator-admission.js";
import type { GatewayPostReadySidecarHandle } from "./server-startup-sidecar-scheduler.js";

type Selection = Parameters<typeof createVerifiedManagedTaskPublisher>[0];
export type ManagedTaskPublisherOwner = (config: OpenClawConfig) => Pick<
  Selection,
  "imageRoot" | "sourceCommit" | "sourceDigest" | "reportFailure"
> &
  PublisherAuthorization & {
    /** Optional private host lifetime. Never replaces the grant or its own liveness checks. */
    readonly deployment?: {
      readonly signal: AbortSignal;
      attach(): void;
      assertCurrent(): void;
      beforeRelease(): void;
      retire(closing: Promise<void>): void;
    };
  };

type Options = Pick<Selection, "scheduler" | "currentRegistry"> & {
  owner: ManagedTaskPublisherOwner;
  operatorContext?: OperatorAdmissionContext;
  config: OpenClawConfig;
  hostServices: NonNullable<PluginRegistryParams["hostServices"]>;
  inactive: boolean;
  register: (handle: GatewayPostReadySidecarHandle) => unknown;
};

export function createManagedPublisherStartupScheduler(scheduler: Selection["scheduler"]) {
  const ready = Promise.withResolvers<boolean>();
  const cancel = () => ready.resolve(false);
  const held: Selection["scheduler"] = {
    scope() {
      const scope = scheduler.scope();
      if (scope.signal.aborted) {
        cancel();
      } else {
        scope.signal.addEventListener("abort", cancel, { once: true });
        void ready.promise.then(() => scope.signal.removeEventListener("abort", cancel));
      }
      return {
        ...scope,
        schedule(job) {
          return scope.schedule({
            ...job,
            run: async () => {
              if ((await ready.promise) && !scope.signal.aborted) {
                await job.run();
              }
            },
          });
        },
      };
    },
  };
  return { scheduler: held, release: () => ready.resolve(true), cancel };
}

export function prepareGatewayManagedTaskPublisher(params: Options) {
  const { config, hostServices } = params;
  if (
    params.inactive ||
    typeof params.owner !== "function" ||
    hostServices.managedTasks ||
    hostServices.managedContinuations
  ) {
    throw new Error("Managed publisher requires one active cold Gateway owner");
  }
  const owner = params.owner(config);
  if (!owner || typeof owner.reportFailure !== "function") {
    throw new Error("Managed publisher requires an authenticated deployment owner");
  }
  const deployment = owner.deployment;
  let listener: ReturnType<typeof addAbortListener> | undefined;
  let openingWebhook = false;
  let registry: PluginRegistry | undefined;
  let closing: Promise<void> | undefined;
  let signal: AbortSignal | undefined;
  let started = false;
  let servicesJoined = false;
  const dispatch = createManagedPublisherStartupScheduler(params.scheduler);
  const selection = createVerifiedManagedTaskPublisher({
    imageRoot: owner.imageRoot,
    sourceCommit: owner.sourceCommit,
    sourceDigest: owner.sourceDigest,
    scheduler: dispatch.scheduler,
    reportFailure: (error) => owner.reportFailure(error),
    currentRegistry() {
      if (closing) {
        return undefined;
      }
      deployment?.assertCurrent();
      return closing || deployment?.signal.aborted ? undefined : params.currentRegistry();
    },
    authorize: bindPublisherAuthorization(owner, config, params.operatorContext),
  });
  const stop = () => {
    if (!closing) {
      signal?.removeEventListener("abort", retire);
      dispatch.cancel();
      listener?.[Symbol.dispose]();
      // The transport can retire synchronously inside subscribe, before the
      // selection holds its detach callback. Fence access now and join that
      // callback once the current synchronous attachment has returned.
      closing = openingWebhook ? Promise.resolve().then(() => selection.stop()) : selection.stop();
      deployment?.retire(closing);
    }
    return closing;
  };
  function retire() {
    void stop().catch((error: unknown) => owner.reportFailure(error));
  }
  function assertStarted() {
    if (
      !started ||
      closing ||
      !registry ||
      !signal ||
      signal.aborted ||
      registry !== params.currentRegistry()
    ) {
      throw new Error("Managed publisher owner is no longer current");
    }
    selection.revalidate();
  }
  try {
    if (deployment) {
      listener = addAbortListener(deployment.signal, retire);
      deployment.attach();
      if (deployment.signal.aborted || closing) {
        throw new Error("Managed publisher deployment has retired");
      }
    }
    params.register({ name: "managed-task-publisher", stop });
    if (deployment?.signal.aborted || closing) {
      throw new Error("Managed publisher retired during registration");
    }
    Object.assign(hostServices, selection.hostServices);
  } catch (error) {
    retire();
    throw error;
  }
  return {
    async start(published: PluginRegistry) {
      try {
        if (registry || closing || params.currentRegistry() !== published) {
          throw new Error("Managed publisher requires the newly published registry");
        }
        registry = published;
        const epoch = capturePluginRegistryLifecycleEpoch(registry);
        signal = epoch && capturePluginRegistryLifecycleSignal(registry, epoch);
        if (!signal || signal.aborted) {
          throw new Error("Managed publisher registry was not published");
        }
        signal.addEventListener("abort", retire, { once: true });
        await selection.start();
        started = true;
        assertStarted();
      } catch (error) {
        await stop();
        throw error;
      }
    },
    release() {
      if (!servicesJoined) {
        throw new Error("Managed publisher services have not joined");
      }
      assertStarted();
      openingWebhook = true;
      try {
        selection.releaseWebhook();
      } finally {
        openingWebhook = false;
      }
      if (closing) {
        throw new Error("Managed publisher retired during webhook subscription");
      }
      deployment?.beforeRelease();
      dispatch.release();
    },
    assertServiceReloadAllowed(serviceIds: ReadonlySet<string>) {
      if (serviceIds.has("mergeguez-pr-lifecycle-recovery")) {
        throw new Error("Managed publisher service replacement requires a cold Gateway restart");
      }
    },
    async finish<T>(startup: Promise<T>) {
      try {
        const handles = await startup;
        assertStarted();
        servicesJoined = true;
        return handles;
      } catch (error) {
        await stop();
        throw error;
      }
    },
    stop,
  };
}
