import { createHash } from "node:crypto";
import { closeSync, readdirSync, realpathSync } from "node:fs";
import path from "node:path";
import { openRootFileSync, readFileDescriptorBoundedSync } from "../infra/boundary-file-read.js";
import {
  getPluginInstance,
  getPluginInstanceIncarnation,
  getPluginInstanceSourceDigest,
} from "../plugins/plugin-instance-scope.js";
import {
  getPluginLoadedEntry,
  getPluginRuntimeEntrySource,
  hasCompletedPluginRuntimeRegistration,
} from "../plugins/plugin-runtime-artifact-binding.js";
import {
  capturePluginRegistryLifecycleEpoch,
  getPluginRecordRegistry,
  isPluginRecordActive,
  isPluginRegistryLifecycleEpochActive,
} from "../plugins/registry-lifecycle.js";
import type { PluginRecord, PluginRegistry } from "../plugins/registry-types.js";
import {
  continuationPluginId as id,
  continuationRuntimeDigest,
} from "../tasks/managed-task-continuations.js";
import {
  attachManagedTaskWebhook,
  type ManagedTaskWebhookTransport,
} from "../tasks/managed-task-flow-ingress.js";
import type { ManagedTaskService } from "../tasks/managed-task-flow-service.js";
import { createManagedTaskFlowExecute } from "../tasks/managed-task-flow-transport.js";
import { createGatewayManagedTaskContinuations } from "./managed-task-continuations.js";
import { createGatewayManagedTaskService } from "./managed-task-service.js";

type Scheduling = Parameters<typeof createGatewayManagedTaskContinuations>[0];
type Admission = NonNullable<ReturnType<Scheduling["verifyPackage"]>>;
type TaskGrant = NonNullable<ReturnType<Parameters<typeof createGatewayManagedTaskService>[0]>>;
type Authorization = TaskGrant &
  Pick<Admission, "owner"> & {
    /** Optional authenticated transport. Neither the plugin nor configuration can install it. */
    webhook?: ManagedTaskWebhookTransport;
  };
type Options = Omit<Scheduling, "verifyPackage"> & {
  /** Canonical filesystem root of the admitted immutable image, "/" on the Gateway. */
  imageRoot: string;
  /** Independent release evidence and the expected 12.12 capture receipt. Never read from the plugin. */
  sourceCommit: string;
  sourceDigest: string;
  currentRegistry(): PluginRegistry | undefined;
  /** Authenticates this exact record, live deployment policy, state owner and original operator. */
  authorize(record: PluginRecord): Authorization | undefined;
};

const packageName = "@fr-meyer/openclaw-mergeguez-pr-lifecycle";
const packageVersion = "0.1.1";
const toolName = "mergeguez_pr_lifecycle";
const serviceId = "mergeguez-pr-lifecycle-recovery";
// Mirrors scripts/docker/package-current-publisher.mjs. Never trust a manifest as its own digest list.
const files = {
  "README.md": "3cbbfb55c6da4b0e665f291d2ab4057a3af17dae4a23f04708ba749038e7c358",
  "index.mjs": "bb9096ec84a7047b016e4a4fedfce8e74be09d5253cd1391f1526ed83560c145",
  "openclaw.plugin.json": "7e59281147e003e735b63f2bc35aacfda065ccd27b37a62b6dcb46bb99a9f3b1",
  "package.json": "25dd78b7559c6e32cc94658eea299c2db16999bb10991da86ac88c5ec520a97c",
  "src/controller.mjs": "378c1a80618b93c0c6721bd71a6fe846d5b08d21eb90b6eeeac53621cae2a648",
  "src/http.mjs": "4561d649093cb3ba50f0e971c908eb949a4e1671bba1b12a550b689b17276498",
  "src/runtime-pin-transition.mjs":
    "23439a97aef32297b4c3d245ec3944991da0c65b0a98f85fd87748689740a092",
  "src/runtime.mjs": continuationRuntimeDigest,
};
function check(value: unknown): asserts value {
  if (!value) {
    throw new Error("Managed publisher deployment is unavailable or no longer current");
  }
}
function readImageFile(rootPath: string, absolutePath: string) {
  check(realpathSync(absolutePath) === absolutePath);
  const file = openRootFileSync({
    rootPath,
    absolutePath,
    boundaryLabel: "managed publisher",
    rejectHardlinks: true,
  });
  if (!file.ok) {
    throw new Error("Managed publisher file unavailable");
  }
  try {
    return readFileDescriptorBoundedSync(file.fd, 512 * 1024);
  } finally {
    if (file.close) {
      file.close();
    } else {
      closeSync(file.fd);
    }
  }
}

/** Cold deployment checks only. The image owner invalidates its grant before replacing any input. */
function imageVerifier({ imageRoot, sourceCommit, sourceDigest }: Options) {
  check(path.isAbsolute(imageRoot) && realpathSync(imageRoot) === imageRoot);
  check(/^[0-9a-f]{40}$/.test(sourceCommit) && /^[0-9a-f]{64}$/.test(sourceDigest));
  const parent = path.join(imageRoot, "app/runtime-plugins");
  const root = path.join(parent, id);
  const entry = path.join(root, "index.mjs");
  const runtime = path.join(root, "src/runtime.mjs");
  const manifest = {
    schema: "openclaw-current-publisher-image-package-v1",
    sourceCommit,
    sourcePath: "scripts/docker/runtime-plugins/" + id,
    packageName,
    packageVersion,
    files,
  };
  function verify() {
    check(realpathSync(parent) === parent && realpathSync(root) === root);
    const src = path.join(root, "src");
    check(realpathSync(src) === src);
    const names = [
      ...readdirSync(root).filter((name) => name !== "src"),
      ...readdirSync(src).map((name) => "src/" + name),
    ];
    check(names.length === Object.keys(files).length);
    for (const [name, digest] of Object.entries(files)) {
      check(names.includes(name));
      check(
        createHash("sha256")
          .update(readImageFile(root, path.join(root, name)))
          .digest("hex") === digest,
      );
    }
    check(
      readImageFile(parent, path.join(parent, "publisher-source.json")).equals(
        Buffer.from(JSON.stringify(manifest, null, 2) + "\n"),
      ),
    );
  }
  verify();
  return { root, entry, runtime, verify, sourceDigest };
}

type Image = ReturnType<typeof imageVerifier>;
function matches(record: PluginRecord, image: Image) {
  return (
    record.id === id &&
    Object.is(record.enabled, true) &&
    record.origin === "config" &&
    record.status === "loaded" &&
    record.packageName === packageName &&
    record.packageVersion === packageVersion &&
    record.rootDir === image.root &&
    record.source === image.entry &&
    getPluginRuntimeEntrySource(record) === image.entry &&
    getPluginInstanceSourceDigest(record) === image.sourceDigest
  );
}

function published(options: Options, record: PluginRecord, image: Image, incarnation: string) {
  const registry = options.currentRegistry();
  check(registry);
  const epoch = capturePluginRegistryLifecycleEpoch(registry);
  check(epoch);
  const owns = (item: { pluginId: string; source: string; rootDir?: string }) =>
    item.pluginId === id && item.source === image.entry && item.rootDir === image.root;
  const tool = registry.tools.find(
    (item) => owns(item) && item.origin === "config" && item.names.includes(toolName),
  );
  const service = registry.services.find(
    (item) => owns(item) && item.origin === "config" && item.id === serviceId,
  );
  const events = registry.agentEventSubscriptions.find(
    (item) => owns(item) && item.subscription.id === "worker-terminal-reconciliation",
  );
  check(tool && service && events);
  function current() {
    check(
      registry &&
        epoch &&
        options.currentRegistry() === registry &&
        getPluginRecordRegistry(registry, record) === registry &&
        isPluginRegistryLifecycleEpochActive(registry, epoch) &&
        isPluginRecordActive(registry, record) &&
        registry.plugins.filter((item) => item.id === id).length === 1 &&
        registry.plugins.includes(record),
    );
    check(
      matches(record, image) &&
        getPluginInstanceIncarnation(record) === incarnation &&
        getPluginInstance(record)?.toolRegistrationComplete &&
        hasCompletedPluginRuntimeRegistration(record) &&
        getPluginLoadedEntry(record)?.rootDir === image.root &&
        getPluginLoadedEntry(record)?.source === image.entry,
    );
    check(
      tool &&
        service &&
        events &&
        owns(tool) &&
        tool.origin === "config" &&
        tool.names.length === 1 &&
        tool.names[0] === toolName &&
        owns(service) &&
        service.origin === "config" &&
        service.id === serviceId &&
        owns(events) &&
        events.subscription.id === "worker-terminal-reconciliation" &&
        registry.tools.includes(tool) &&
        registry.services.includes(service) &&
        registry.agentEventSubscriptions.includes(events),
    );
  }
  current();
  const grant = options.authorize(record);
  check(
    grant && typeof grant.owner === "function" && typeof grant.bindSessionAuthority === "function",
  );
  const config = grant.config;
  const context = grant.context;
  const webhook = grant.webhook;
  function assertCurrent() {
    current();
    check(
      grant && grant.config === config && grant.context === context && grant.webhook === webhook,
    );
    grant.assertCurrent();
    context.admission.assertCurrent();
    const entry = config.plugins?.entries?.[id];
    const policy = entry?.config;
    check(
      entry?.enabled === true &&
        policy?.enabled === true &&
        policy.expectedRuntimePath === image.runtime &&
        policy.expectedRuntimeSha256 === continuationRuntimeDigest &&
        typeof policy.ownerSessionKey === "string" &&
        policy.ownerSessionKey.trim(),
    );
  }
  assertCurrent();
  return { grant, assertCurrent };
}

/** Create before full registration. Start after publishing this registry and before starting its services.
 * The registration facade has no access to state until the exact published owner has granted it.
 */
export function createVerifiedManagedTaskPublisher(options: Options) {
  const image = imageVerifier(options);
  let selected: { record: PluginRecord; incarnation: string } | undefined;
  let active: ReturnType<typeof published> | undefined;
  let closed = false;
  let started = false;
  function current() {
    check(!closed && active);
    try {
      active.assertCurrent();
    } catch (error) {
      closed = true;
      throw error;
    }
    return active.grant;
  }
  const live = createGatewayManagedTaskService((record) =>
    started && record === selected?.record ? current() : undefined,
  );
  const managedTasks: ManagedTaskService = {
    admit(record) {
      if (closed || !matches(record, image)) {
        return undefined;
      }
      const incarnation = getPluginInstanceIncarnation(record);
      if (!incarnation) {
        return undefined;
      }
      selected ??= { record, incarnation };
      if (selected.record !== record || selected.incarnation !== incarnation) {
        return undefined;
      }
      const binding = () => {
        const ready = live.admit(record);
        check(ready);
        return ready;
      };
      return {
        assertCurrent() {
          current();
        },
        bindSessionAuthority(input, kind) {
          return binding().bindSessionAuthority(input, kind);
        },
        execute(command, authority) {
          return binding().execute(command, {
            assertCurrent() {
              current();
              authority.assertCurrent();
            },
          });
        },
        cancel(claim, assertCurrent) {
          return binding().cancel(claim, () => {
            current();
            assertCurrent();
          });
        },
      };
    },
  };
  const managedContinuations = createGatewayManagedTaskContinuations({
    scheduler: options.scheduler,
    env: options.env,
    reportFailure: options.reportFailure,
    verifyPackage(record) {
      if (record !== selected?.record) {
        return undefined;
      }
      current();
      return {
        sourceDigest: image.sourceDigest,
        runtimeSha256: continuationRuntimeDigest,
        assertCurrent() {
          current();
        },
        owner(sessionKey) {
          return current().owner(sessionKey);
        },
      };
    },
  });
  let webhook: ReturnType<typeof attachManagedTaskWebhook> | undefined;
  const stop = async () => {
    closed = true;
    active = undefined;
    try {
      await webhook?.stop();
    } finally {
      await managedContinuations.stop();
    }
  };
  return {
    hostServices: { managedTasks, managedContinuations },
    async start() {
      check(selected && !active && !closed);
      try {
        image.verify();
        active = published(options, selected.record, image, selected.incarnation);
        await managedContinuations.start();
        current();
        started = true;
      } catch (error) {
        await stop();
        throw error;
      }
    },
    releaseWebhook() {
      check(started);
      const grant = current();
      if (grant.webhook && !webhook) {
        webhook = attachManagedTaskWebhook(
          grant.webhook,
          createManagedTaskFlowExecute(grant.context),
          () => {
            current();
          },
        );
      }
    },
    /** Run at image-owner verification boundaries. A mismatch permanently revokes this selection. */
    revalidate() {
      current();
      try {
        image.verify();
        current();
      } catch (error) {
        closed = true;
        throw error;
      }
    },
    stop,
  };
}
