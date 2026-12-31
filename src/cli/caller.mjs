/**
 * Trusted host entry beside dist/cli/run-main.js in a separately reviewed build.
 * No automatic startup. The local host supplies an independent image check,
 * one unshared revocation signal, and either a live owner or an explicit
 * request to wait for operator consent after this cold startup.
 */
import { addAbortListener } from "node:events";
import { realpathSync } from "node:fs";
import { isAbsolute } from "node:path";
import { types } from "node:util";
import { bindPublisher1212 } from "./owner.mjs";
import { runDeploymentGateway } from "./run-main.js";

const consumed = new WeakSet();
let running = false;

function requireLive(ok) {
  if (!ok) {
    throw new Error("Publisher deployment is unavailable or retired");
  }
}

// A new launch consumes both records. The deployment host must authenticate
// the approval separately from its live measurement of the running image.
const consumedApprovals = new WeakSet();
const consumedMeasurements = new WeakSet();

function requireRelease(value, measured) {
  const keys = measured
    ? ["sourceCommit", "imageDigest", "imageRoot"]
    : ["sourceCommit", "imageDigest"];
  requireLive(value !== null && typeof value === "object" && !types.isProxy(value));
  const proto = Object.getPrototypeOf(value);
  requireLive((proto === Object.prototype || proto === null) && Object.isFrozen(value));
  requireLive(Reflect.ownKeys(value).length === keys.length);
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    requireLive(
      descriptor && Object.hasOwn(descriptor, "value") && typeof descriptor.value === "string",
    );
  }
  requireLive(/^[0-9a-f]{40}$/.test(value.sourceCommit) && !/^0{40}$/.test(value.sourceCommit));
  requireLive(
    /^sha256:[0-9a-f]{64}$/.test(value.imageDigest) && !/^sha256:0{64}$/.test(value.imageDigest),
  );
}

// The prompt variant accepts a single frozen, data-only shape. Never infer
// consent mode from an absent owner or a partial deployment.
function fixed(value, keys) {
  requireLive(value !== null && typeof value === "object" && !types.isProxy(value));
  const proto = Object.getPrototypeOf(value);
  requireLive((proto === Object.prototype || proto === null) && Object.isFrozen(value));
  requireLive(Reflect.ownKeys(value).length === keys.length);
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    requireLive(descriptor?.enumerable && Object.hasOwn(descriptor, "value"));
  }
}

function promptDeployment(host) {
  fixed(host, ["mode", "deployment", "policy", "intent", "bindEnrolled"]);
  const { deployment, policy, intent, bindEnrolled } = host;
  requireLive(host.mode === "prompt" && !("owner" in host) && typeof bindEnrolled === "function");
  fixed(policy, ["enabled", "agentId", "sessionKey"]);
  requireLive(
    policy.enabled === true &&
      typeof policy.agentId === "string" &&
      /^[a-z0-9][a-z0-9_-]{0,63}$/.test(policy.agentId) &&
      typeof policy.sessionKey === "string" &&
      /^[a-zA-Z0-9:_-]{1,256}$/.test(policy.sessionKey) &&
      policy.sessionKey.startsWith("agent:" + policy.agentId + ":") &&
      policy.sessionKey.length > policy.agentId.length + 7,
  );
  fixed(intent, ["idempotencyKey", "profileId", "agentId", "sessionKey"]);
  requireLive(intent.agentId === policy.agentId && intent.sessionKey === policy.sessionKey);
  for (const id of [intent.idempotencyKey, intent.profileId]) {
    requireLive(typeof id === "string" && /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,255}$/.test(id));
  }
  requireLive(deployment !== null && typeof deployment === "object" && !types.isProxy(deployment));
  fixed(deployment, [
    "imageRoot",
    "sourceDigest",
    "approvedRelease",
    "signal",
    "readVerifiedRelease",
    "assertCurrent",
    "reportFailure",
    ...("webhook" in deployment ? ["webhook"] : []),
  ]);
  const { imageRoot, sourceDigest, webhook } = deployment;
  requireLive(
    !("owner" in deployment) &&
      typeof deployment.reportFailure === "function" &&
      typeof sourceDigest === "string" &&
      /^[0-9a-f]{64}$/.test(sourceDigest) &&
      !/^0+$/.test(sourceDigest) &&
      typeof imageRoot === "string" &&
      isAbsolute(imageRoot) &&
      realpathSync(imageRoot) === imageRoot,
  );
  if (webhook !== undefined) {
    requireLive(
      webhook !== null &&
        typeof webhook === "object" &&
        !types.isProxy(webhook) &&
        Object.isFrozen(webhook) &&
        typeof webhook.subscribe === "function" &&
        typeof webhook.authenticate === "function",
    );
  }
  return deployment;
}

export async function runPublisherDeploymentHost1212(host) {
  requireLive(host !== null && typeof host === "object" && !types.isProxy(host));
  const prompt = "mode" in host;
  const deploymentHost = prompt ? promptDeployment(host) : host;
  const { imageRoot, owner, signal, assertCurrent, approvedRelease, readVerifiedRelease } =
    deploymentHost;
  requireLive(
    (prompt ? owner === undefined : typeof owner === "function") &&
      typeof assertCurrent === "function" &&
      typeof readVerifiedRelease === "function" &&
      signal instanceof AbortSignal &&
      !signal.aborted &&
      !consumed.has(signal) &&
      !running,
  );
  consumed.add(signal);
  running = true;
  const lifetime = new AbortController();
  const retire = () => lifetime.abort();
  function guarded(fn) {
    try {
      requireLive(!lifetime.signal.aborted && !signal.aborted);
      const result = fn();
      requireLive(!lifetime.signal.aborted && !signal.aborted);
      return result;
    } catch (error) {
      retire();
      throw error;
    }
  }
  const sameHost = () =>
    (prompt ? host.deployment === deploymentHost : !("mode" in host)) &&
    deploymentHost.imageRoot === imageRoot &&
    deploymentHost.owner === owner &&
    deploymentHost.signal === signal &&
    deploymentHost.assertCurrent === assertCurrent &&
    deploymentHost.approvedRelease === approvedRelease &&
    deploymentHost.readVerifiedRelease === readVerifiedRelease;
  function readHost(fn) {
    return guarded(() => {
      const result = fn.call(deploymentHost);
      if (types.isPromise(result)) {
        result.catch(() => {});
        requireLive(false);
      }
      return result;
    });
  }
  let measured;
  let checking = false;
  function current() {
    guarded(() => {
      requireLive(!checking);
      checking = true;
      try {
        requireLive(sameHost());
        requireLive(readHost(assertCurrent) === undefined && sameHost());
        const live = readHost(readVerifiedRelease);
        requireLive(sameHost());
        requireRelease(live, true);
        if (measured === undefined) {
          requireLive(!consumedMeasurements.has(live));
          consumedMeasurements.add(live);
          measured = live;
        }
        requireLive(
          live === measured &&
            live.imageRoot === imageRoot &&
            live.sourceCommit === approvedRelease.sourceCommit &&
            live.imageDigest === approvedRelease.imageDigest,
        );
      } finally {
        checking = false;
      }
    });
  }

  let listener;
  let selected = false;
  let releasing = false;
  let shutdown;
  try {
    listener = addAbortListener(signal, retire);
    requireRelease(approvedRelease, false);
    requireLive(!consumedApprovals.has(approvedRelease));
    consumedApprovals.add(approvedRelease);
    current();
    if (prompt) {
      // The coordinator receives the same approval and measurement objects.
      // All reads are live, and a failed read retires the entire launch.
      const deployment = Object.freeze({
        ...deploymentHost,
        signal: lifetime.signal,
        assertCurrent: current,
        readVerifiedRelease() {
          current();
          return measured;
        },
        reportFailure(error) {
          return deploymentHost.reportFailure(error);
        },
      });
      const scoped = Object.freeze({
        mode: "prompt",
        deployment,
        policy: host.policy,
        intent: host.intent,
        bindEnrolled(received, provider) {
          requireLive(received === deployment);
          current();
          return host.bindEnrolled(received, provider);
        },
      });
      const { runPromptDeployment } = await import("../gateway/managed-task-publisher-prompt.js");
      current();
      // The private Gateway module owns the one-use sentinel, paused startup,
      // registration and withdrawal. A paused Gateway requires no grant.
      await runPromptDeployment(scoped, runDeploymentGateway);
      return;
    }
    const bind = bindPublisher1212({
      imageRoot,
      release: measured,
      owner: (config) => owner.call(host, config),
      assertCurrent: current,
    });
    function select(config) {
      return guarded(() => {
        // A second instance needs a new cold start and fresh host authority.
        requireLive(!selected);
        selected = true;
        const source = bind(config);
        const method = source.authorizeScope === undefined ? "authorize" : "authorizeScope";
        let attached = false;
        const deployment = Object.freeze({
          // An older launcher alone must never reach the issuer.
          attach() {
            guarded(() => {
              requireLive(!attached);
              source.assertCurrent();
              attached = true;
            });
          },
          signal: lifetime.signal,
          assertCurrent: () => guarded(source.assertCurrent),
          beforeRelease() {
            guarded(source.assertCurrent);
            releasing = true;
          },
          retire(closing) {
            shutdown = closing;
            retire();
          },
        });
        return Object.freeze({
          imageRoot: source.imageRoot,
          sourceCommit: source.sourceCommit,
          sourceDigest: source.sourceDigest,
          reportFailure: source.reportFailure,
          deployment,
          // Do not proxy, cache, copy or mint the original grant.
          [method]: (record) =>
            guarded(() => {
              requireLive(attached);
              return source[method](record);
            }),
        });
      });
    }
    await runDeploymentGateway(select);
    requireLive(releasing);
  } finally {
    retire();
    listener?.[Symbol.dispose]();
    try {
      await Promise.resolve(shutdown);
    } finally {
      running = false;
    }
  }
}
