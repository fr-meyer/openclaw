// Opt-in Gateway startup. The caller is a trusted Gateway owner, never
// plugin configuration, environment data, a user payload or an approval record.
import { addAbortListener } from "node:events";
import { types } from "node:util";
import { bindPublisher1212 } from "../cli/owner.mjs";
import {
  capturePluginRegistryLifecycleEpoch,
  capturePluginRegistryLifecycleSignal,
  isPluginRegistryLifecycleEpochActive,
} from "../plugins/registry-lifecycle.js";
import { continuationPluginId } from "../tasks/managed-task-continuations.js";
import { prepareGatewayManagedTaskPublisher } from "./managed-task-publisher-lifecycle.js";
import { createNativePublisherConsent } from "./native-consent.mjs";

const plugin = continuationPluginId;
const serviceId = "mergeguez-pr-lifecycle-recovery";
const reserved = new WeakSet();
const unavailable = () => new Error("Publisher activation unavailable or retired");
function requireCurrent(ok) {
  if (!ok) {
    throw unavailable();
  }
}

function synchronous(value) {
  if (types.isPromise(value)) {
    value.catch(() => {});
  }
  requireCurrent(value === undefined);
}

function fixed(value) {
  return (
    value !== null &&
    typeof value === "object" &&
    !types.isProxy(value) &&
    Object.isFrozen(value) &&
    Reflect.ownKeys(value).every((key) =>
      Object.hasOwn(Object.getOwnPropertyDescriptor(value, key), "value"),
    )
  );
}

function exactRegistration(registry) {
  const registrations = registry.services.filter(
    (entry) => entry.pluginId === plugin || entry.id === serviceId,
  );
  const [entry] = registrations;
  requireCurrent(
    registrations.length === 1 &&
      entry.pluginId === plugin &&
      entry.id === serviceId &&
      entry.origin === "config" &&
      entry.service?.id === serviceId,
  );
  return entry;
}

// This explicit entry is separate from the existing cold path. No activation is
// attempted by a normal Gateway startup. The registration is supplied by the
// trusted startup owner only after the exact published registry is available.
export function prepareOptInPublisher({
  deployment,
  policy,
  context,
  config,
  scheduler,
  hostServices,
  currentRegistry,
  register,
  bindEnrolled,
  inactive,
}) {
  requireCurrent(
    inactive === false &&
      fixed(policy) &&
      policy.enabled === true &&
      fixed(deployment) &&
      fixed(deployment.approvedRelease) &&
      typeof deployment.assertCurrent === "function" &&
      typeof deployment.readVerifiedRelease === "function" &&
      typeof deployment.reportFailure === "function" &&
      typeof bindEnrolled === "function" &&
      typeof register === "function" &&
      typeof currentRegistry === "function" &&
      deployment.signal instanceof AbortSignal &&
      !deployment.signal.aborted &&
      !reserved.has(deployment.signal) &&
      !reserved.has(deployment.approvedRelease) &&
      !hostServices.managedTasks &&
      !hostServices.managedContinuations,
  );
  const entry = config.plugins?.entries?.[plugin];
  const settings = entry?.config;
  const { sourceCommit, imageDigest } = deployment.approvedRelease;
  requireCurrent(
    context.getRuntimeConfig() === config &&
      entry?.enabled === true &&
      settings?.enabled === true &&
      settings.ownerSessionKey === policy.sessionKey &&
      typeof sourceCommit === "string" &&
      /^[0-9a-f]{40}$/.test(sourceCommit) &&
      !/^0+$/.test(sourceCommit) &&
      typeof imageDigest === "string" &&
      /^sha256:[0-9a-f]{64}$/.test(imageDigest) &&
      !/^sha256:0+$/.test(imageDigest) &&
      typeof deployment.sourceDigest === "string" &&
      /^[0-9a-f]{64}$/.test(deployment.sourceDigest),
  );
  reserved.add(deployment.signal);
  reserved.add(deployment.approvedRelease);
  const lifetime = new AbortController();
  let phase = "preparing";
  let seenImage;
  let registry;
  let epoch;
  let registration;
  let registrationService;
  let services;
  let activateService;
  let stopServices;
  let native;
  let selected;
  let enrollment;
  let attached = false;
  let authorized = false;
  let released = false;
  let running;
  let closing;
  let publisher;
  let stopSelection;
  let selectionCleanup;
  let reading = false;
  const listeners = [];
  const listen = (signal) => {
    requireCurrent(signal instanceof AbortSignal && !signal.aborted);
    listeners.push(addAbortListener(signal, retire));
  };

  function guard() {
    try {
      requireCurrent(
        !reading && !closing && !lifetime.signal.aborted && !deployment.signal.aborted,
      );
      reading = true;
      synchronous(deployment.assertCurrent());
      const image = deployment.readVerifiedRelease();
      requireCurrent(
        fixed(image) &&
          image !== deployment.approvedRelease &&
          image.imageRoot === deployment.imageRoot &&
          image.sourceCommit === sourceCommit &&
          image.imageDigest === imageDigest &&
          (!seenImage || seenImage === image),
      );
      seenImage = image;
      requireCurrent(
        context.getRuntimeConfig() === config &&
          config.plugins?.entries?.[plugin] === entry &&
          entry.enabled === true &&
          entry.config === settings &&
          settings.enabled === true &&
          settings.ownerSessionKey === policy.sessionKey,
      );
      if (registry) {
        requireCurrent(
          currentRegistry() === registry &&
            isPluginRegistryLifecycleEpochActive(registry, epoch) &&
            exactRegistration(registry) === registration &&
            registration.service === registrationService,
        );
      }
      if (services) {
        requireCurrent(
          services.activateDeferred === activateService && services.stop === stopServices,
        );
      }
      if (enrollment) {
        requireCurrent(!enrollment.host.signal.aborted);
        synchronous(enrollment.host.assertCurrent());
      }
      requireCurrent(!closing && !lifetime.signal.aborted && !deployment.signal.aborted);
    } catch {
      retire();
      throw unavailable();
    } finally {
      reading = false;
    }
  }

  function report() {
    try {
      deployment.reportFailure(unavailable());
    } catch {
      /* Shutdown is already fenced. */
    }
  }

  function retire() {
    void withdraw().catch(report);
  }

  // Fence immediately, then join both service and publisher owners. This promise
  // is published before abort callbacks can reenter us. No cleanup failure
  // permits a restart and the in-flight activation cannot outlive withdrawal.
  function withdraw() {
    if (closing) {
      return closing;
    }
    const completion = Promise.withResolvers();
    closing = completion.promise;
    phase = "retiring";
    const pending = [];
    function join(command) {
      try {
        pending.push(Promise.resolve(command()));
      } catch (error) {
        pending.push(Promise.reject(error instanceof Error ? error : unavailable()));
      }
    }
    for (const listener of listeners.splice(0)) {
      join(() => listener[Symbol.dispose]());
    }
    join(() => lifetime.abort());
    join(() => native?.close());
    join(() => enrollment?.close());
    if (stopSelection) {
      join(stopSelection);
    }
    if (selectionCleanup) {
      join(() => selectionCleanup);
    }
    if (services) {
      join(async () => {
        const result = stopServices.call(services, { strict: true, pluginIds: new Set([plugin]) });
        requireCurrent(types.isPromise(result));
        const outcome = await result;
        requireCurrent(outcome === undefined || outcome?.errors?.length === 0);
      });
    }
    if (running) {
      join(() => running.catch(() => {}));
    }
    void Promise.allSettled(pending).then((results) => {
      phase = "retired";
      if (results.some((row) => row.status === "rejected")) {
        completion.reject(new Error("Publisher withdrawal did not complete cleanly"));
      } else {
        completion.resolve();
      }
    });
    return closing;
  }

  function owner(liveConfig) {
    requireCurrent(liveConfig === config && phase === "preparing");
    return Object.freeze({
      imageRoot: deployment.imageRoot,
      sourceCommit,
      sourceDigest: deployment.sourceDigest,
      reportFailure: report,
      deployment: Object.freeze({
        signal: lifetime.signal,
        attach() {
          guard();
          requireCurrent(!attached && phase === "preparing");
          attached = true;
        },
        assertCurrent: guard,
        beforeRelease() {
          guard();
          requireCurrent(authorized && !released && phase === "releasing");
          released = true;
        },
        retire(task) {
          selectionCleanup = task;
          retire();
        },
      }),
      authorizeScope(record) {
        guard();
        requireCurrent(
          phase === "recovering" &&
            !authorized &&
            selected &&
            attached &&
            registry.plugins.includes(record) &&
            record.id === plugin,
        );
        const scope = selected.authorizeScope(record);
        requireCurrent(fixed(scope) && scope.config === config && !("context" in scope));
        const nativeLease = native.provider.currentEnrollment();
        const original = scope.owner(policy.sessionKey);
        requireCurrent(
          nativeLease && original.source === nativeLease.source && !("context" in original),
        );
        synchronous(original.assertCurrent());
        guard();
        authorized = true;
        return scope;
      },
    });
  }

  try {
    guard();
    listen(deployment.signal);
    // Reject even an equal-looking replacement while the question is open.
    // Keep this separate from guard(), which in turn checks the native lease.
    const consentDeployment = Object.freeze({
      ...deployment,
      readVerifiedRelease() {
        const current = deployment.readVerifiedRelease();
        requireCurrent(current === seenImage && !closing && !lifetime.signal.aborted);
        return current;
      },
    });
    native = createNativePublisherConsent({ context, deployment: consentDeployment, policy });
    publisher = prepareGatewayManagedTaskPublisher({
      owner,
      operatorContext: context,
      config,
      scheduler,
      hostServices,
      currentRegistry,
      inactive: false,
      register(item) {
        requireCurrent(
          item.name === "managed-task-publisher" &&
            typeof item.stop === "function" &&
            !stopSelection,
        );
        stopSelection = item.stop;
        register(Object.freeze({ name: item.name, stop: withdraw }));
      },
    });
    requireCurrent(attached && stopSelection && !closing);
    phase = "prepared";
  } catch (error) {
    retire();
    throw error;
  }

  // Startup receives no authority. Bind the published service once, and only
  // after ordinary services have finished starting with this plugin deferred.
  function ready(published, handle) {
    requireCurrent(phase === "prepared" && !closing);
    try {
      requireCurrent(
        published &&
          published === currentRegistry() &&
          typeof handle?.activateDeferred === "function" &&
          typeof handle.stop === "function",
      );
      registry = published;
      epoch = capturePluginRegistryLifecycleEpoch(registry);
      requireCurrent(epoch);
      listen(capturePluginRegistryLifecycleSignal(registry, epoch));
      registration = exactRegistration(registry);
      registrationService = registration.service;
      services = handle;
      activateService = handle.activateDeferred;
      stopServices = handle.stop;
      guard();
      phase = "ready";
    } catch {
      retire();
      throw unavailable();
    }
  }

  async function start(input) {
    guard();
    await native.requestEnrollment(input);
    guard();
    requireCurrent(phase === "asking");
    const lease = native.provider.currentEnrollment();
    requireCurrent(lease);
    listen(lease.signal);
    enrollment = bindEnrolled(deployment, native.provider);
    requireCurrent(
      fixed(enrollment) &&
        fixed(enrollment.host) &&
        typeof enrollment.close === "function" &&
        enrollment.host.imageRoot === deployment.imageRoot &&
        enrollment.host.approvedRelease === deployment.approvedRelease,
    );
    listen(enrollment.host.signal);
    guard();
    selected = bindPublisher1212({
      imageRoot: deployment.imageRoot,
      release: seenImage,
      owner: enrollment.host.owner,
      assertCurrent: enrollment.host.assertCurrent,
    })(config);
    requireCurrent(
      typeof selected.authorizeScope === "function" && selected.authorize === undefined,
    );
    guard();
    phase = "recovering";
    await publisher.start(registry);
    guard();
    requireCurrent(authorized);
    phase = "joining";
    const joining = activateService.call(services, registration, guard);
    requireCurrent(types.isPromise(joining));
    await publisher.finish(joining);
    guard();
    phase = "releasing";
    publisher.release();
    guard();
    requireCurrent(released);
    phase = "active";
  }

  async function enroll(input) {
    requireCurrent(phase === "ready" && !running && !closing);
    phase = "asking";
    // Establish the join handle before any native or provider callbacks.
    running = Promise.resolve().then(() => start(input));
    try {
      await running;
      guard();
      requireCurrent(phase === "active");
    } catch {
      await withdraw();
      throw unavailable();
    }
  }

  return Object.freeze({
    ready,
    enroll,
    withdraw,
    get status() {
      return phase;
    },
    assertServiceReloadAllowed(serviceIds) {
      publisher.assertServiceReloadAllowed(serviceIds);
    },
  });
}
