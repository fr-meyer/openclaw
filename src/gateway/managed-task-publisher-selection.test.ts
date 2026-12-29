import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { GatewayScheduler } from "../infra/gateway-scheduler.js";
import { PluginInstance } from "../plugins/plugin-instance.js";
import { bindPluginRuntimeArtifactSelection } from "../plugins/plugin-runtime-artifact-binding.js";
import { createEmptyPluginRegistry } from "../plugins/registry-empty.js";
import {
  markPluginRegistryActive,
  markPluginRegistryRetired,
} from "../plugins/registry-lifecycle.js";
import type { PluginRecord, PluginRegistryParams } from "../plugins/registry-types.js";
import {
  closeOpenClawStateDatabaseAsync,
  openOpenClawStateDatabase,
} from "../state/openclaw-state-db.js";
import { captureOpenClawStateWorkerContext } from "../state/openclaw-state-worker-context.js";
import {
  continuationPluginId as id,
  continuationController,
  continuationMessage,
  continuationTag,
  continuationRuntimeDigest,
} from "../tasks/managed-task-continuations.js";
import type { ManagedTaskFlowRecord } from "../tasks/managed-task-flow-contract.js";
import type { ManagedTaskWebhookTransport } from "../tasks/managed-task-flow-ingress.js";
import { bindManagedTaskController } from "../tasks/managed-task-flow-service.js";
import {
  createManagedPublisherStartupScheduler,
  prepareGatewayManagedTaskPublisher,
} from "./managed-task-publisher-lifecycle.js";
import { createVerifiedManagedTaskPublisher } from "./managed-task-publisher-selection.js";
const sourceCommit = "a".repeat(40);
const sourceDigest = "b".repeat(64);
const ownerSessionKey = "agent:main:owner";
const docker = fileURLToPath(new URL("../../scripts/docker/", import.meta.url));
let imageRoot: string;
let rootDir: string;
const cleanup = new Set<() => Promise<void>>();
beforeEach(() => {
  imageRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "publisher-selection-")));
  const app = path.join(imageRoot, "app");
  fs.mkdirSync(app);
  const install = path.join(app, "runtime-plugins");
  execFileSync(process.execPath, [
    path.join(docker, "package-current-publisher.mjs"),
    "--source",
    path.join(docker, "runtime-plugins", id),
    "--out",
    install,
    "--commit",
    sourceCommit,
  ]);
  rootDir = path.join(install, id);
  vi.stubEnv("OPENCLAW_STATE_DIR", path.join(imageRoot, "state"));
});
afterEach(async () => {
  for (const stop of cleanup) {
    await stop();
  }
  cleanup.clear();
  await closeOpenClawStateDatabaseAsync();
  vi.unstubAllEnvs();
  fs.rmSync(imageRoot, { force: true, recursive: true, maxRetries: 5 });
});
function deployment() {
  const source = path.join(rootDir, "index.mjs");
  const runtime = path.join(rootDir, "src/runtime.mjs");
  const record = {
    id,
    rootDir,
    source,
    enabled: true,
    origin: "config",
    status: "loaded",
    packageName: "@fr-meyer/openclaw-mergeguez-pr-lifecycle",
    packageVersion: "0.1.1",
  } as PluginRecord;
  const registry = createEmptyPluginRegistry();
  const instance = new PluginInstance(id, { record, registry });
  instance.sourceDigest = sourceDigest;
  const artifact = bindPluginRuntimeArtifactSelection(record, {
    runtimeEntry: { source, rootDir },
  });
  const registration = { pluginId: id, source, rootDir, origin: "config" as const };
  const policy = {
    enabled: true,
    expectedRuntimeSha256: continuationRuntimeDigest,
    expectedRuntimePath: runtime,
    ownerSessionKey,
  };
  const config = { plugins: { entries: { [id]: { enabled: true, config: policy } } } };
  const serviceId = "mergeguez-pr-lifecycle-recovery";
  const publish = () => {
    registry.plugins.push(record);
    registry.tools.push({
      ...registration,
      names: ["mergeguez_pr_lifecycle"],
      optional: true,
      factory: () => null,
    });
    registry.services.push({
      ...registration,
      id: serviceId,
      service: { id: serviceId, start() {} },
    });
    registry.agentEventSubscriptions.push({
      ...registration,
      subscription: { id: "worker-terminal-reconciliation", streams: ["lifecycle"], handle() {} },
    });
    instance.toolRegistrationComplete = true;
    artifact.runtimeRegistrationComplete = true;
    markPluginRegistryActive(registry);
  };
  cleanup.add(async () => {
    markPluginRegistryRetired(registry);
    await instance.dispose();
  });
  const assertCurrent = vi.fn(() => {});
  const owner = vi.fn(() => {
    throw new Error("No operator source supplied");
  });
  const authorize = vi.fn((candidate: PluginRecord) =>
    candidate === record
      ? {
          config,
          context: captureOpenClawStateWorkerContext({ path: openOpenClawStateDatabase().path }),
          assertCurrent,
          owner,
          bindSessionAuthority({ sessionKey }: { sessionKey: string }) {
            return {
              controllerId: continuationController,
              access: "control" as const,
              ownerKey: sessionKey,
              legacyOwnerObservation: false as const,
              assertCurrent,
              assertOwnerSelection: vi.fn(),
            };
          },
        }
      : undefined,
  );
  const options = {
    imageRoot,
    sourceDigest,
    sourceCommit,
    authorize,
    currentRegistry: () => registry,
    scheduler: new GatewayScheduler(),
    reportFailure: vi.fn(),
  };
  return {
    record,
    registry,
    artifact,
    instance,
    authorize,
    assertCurrent,
    owner,
    policy,
    options,
    publish,
    config,
  };
}
function fixture() {
  const {
    record,
    registry,
    artifact,
    instance,
    authorize,
    assertCurrent,
    owner,
    policy,
    options,
    publish,
  } = deployment();
  const selection = createVerifiedManagedTaskPublisher(options);
  cleanup.add(selection.stop);
  const { managedContinuations, managedTasks } = selection.hostServices;
  const tasks = bindManagedTaskController(managedTasks, record, () => {});
  const schedule = managedContinuations.bind(record, managedTasks, () => {});
  const open = () => tasks?.managedFlows.bindSession({ sessionKey: ownerSessionKey });
  return {
    record,
    registry,
    artifact,
    instance,
    authorize,
    assertCurrent,
    owner,
    policy,
    options,
    selection,
    managedTasks,
    publish,
    tasks,
    open,
    schedule,
  };
}

it("binds full registration only to the published loaded owner and immediately fences a changed policy", async () => {
  const f = fixture();
  expect(f.tasks?.availability.controllerParity).toBe(true);
  expect(f.open).toThrow();
  expect(f.authorize).toHaveBeenCalledTimes(0);
  f.publish();
  const starting = f.selection.start();
  expect(f.open).toThrow();
  await starting;
  const binding = f.open();
  expect(binding).toBeDefined();
  await binding?.close();
  f.selection.revalidate();
  expect(f.managedTasks.admit({ ...f.record })).toBeUndefined();
  const flowId = "fixture";
  await expect(
    f.schedule?.schedule({
      sessionKey: ownerSessionKey,
      agentId: "main",
      message: continuationMessage({ flowId, expectedRevision: 0, action: "continue" }),
      name: "Mergeguez PR lifecycle continue " + flowId,
      tag: continuationTag(flowId),
      delayMs: 1000,
      deliveryMode: "none",
      deleteAfterRun: true,
    }),
  ).rejects.toThrow("No operator source supplied");
  expect(f.owner).toHaveBeenCalledTimes(1);
  expect(f.options.scheduler.nextWakeAtMs).toBeNull();
  f.policy.expectedRuntimeSha256 = "0".repeat(64);
  expect(f.open).toThrow();
  f.policy.expectedRuntimeSha256 = continuationRuntimeDigest;
  expect(f.open).toThrow();
});
it.each([
  "disabled",
  "incomplete",
  "unpublished",
  "missing service",
  "duplicate",
  "digest",
  "alias",
  "stale record",
  "grant",
])("denies %s before serving a task", async (reason) => {
  const f = fixture();
  f.publish();
  switch (reason) {
    case "disabled":
      f.record.enabled = false;
      break;
    case "incomplete":
      f.artifact.runtimeRegistrationComplete = false;
      break;
    case "unpublished":
      markPluginRegistryRetired(f.registry);
      break;
    case "missing service":
      f.registry.services.length = 0;
      break;
    case "duplicate":
      f.registry.plugins.push({ ...f.record });
      break;
    case "digest":
      f.instance.sourceDigest = "a".repeat(64);
      break;
    case "alias":
      f.artifact.runtimeEntry.source = path.join(rootDir, "other.mjs");
      break;
    case "stale record":
      f.registry.plugins[0] = { ...f.record };
      break;
    case "grant":
      f.authorize.mockReturnValue(undefined);
      break;
  }
  await expect(f.selection.start()).rejects.toThrow();
  expect(f.open).toThrow();
  expect(f.owner).toHaveBeenCalledTimes(0);
  if (reason !== "grant") {
    expect(f.authorize).toHaveBeenCalledTimes(0);
  }
});
it.each(["file", "directory", "sibling", "symlink", "hardlink", "manifest"])(
  "refuses altered or ambiguous package input %s before publication",
  async (reason) => {
    const f = fixture();
    const file = path.join(rootDir, "src/http.mjs");
    const other = path.join(imageRoot, "copy");
    switch (reason) {
      case "file":
        fs.appendFileSync(file, "\n");
        break;
      case "directory":
        fs.renameSync(path.join(rootDir, "src"), other);
        fs.symlinkSync(other, path.join(rootDir, "src"), "dir");
        break;
      case "sibling":
        fs.writeFileSync(path.join(rootDir, "other.mjs"), "");
        break;
      case "symlink":
        fs.renameSync(file, other);
        fs.symlinkSync(other, file);
        break;
      case "hardlink":
        fs.linkSync(file, other);
        break;
      case "manifest":
        fs.writeFileSync(path.join(rootDir, "../publisher-source.json"), "{}");
        break;
    }
    expect(() => createVerifiedManagedTaskPublisher(f.options)).toThrow();
    f.publish();
    await expect(f.selection.start()).rejects.toThrow();
    expect(f.authorize).toHaveBeenCalledTimes(0);
  },
);

it.each(["receipt", "authority", "replacement", "epoch", "file"])(
  "revokes every retained handle on %s change",
  async (reason) => {
    const f = fixture();
    f.publish();
    await f.selection.start();
    const binding = f.open();
    expect(binding).toBeDefined();
    switch (reason) {
      case "receipt":
        f.instance.sourceDigest = "0".repeat(64);
        break;
      case "authority":
        f.assertCurrent.mockImplementation(() => {
          throw new Error("revoked");
        });
        break;
      case "replacement":
        f.registry.plugins[0] = { ...f.record };
        break;
      case "epoch":
        markPluginRegistryActive(f.registry);
        break;
      case "file":
        fs.appendFileSync(path.join(rootDir, "src/runtime.mjs"), "\n");
        expect(() => f.selection.revalidate()).toThrow();
        break;
    }
    expect(() => binding?.assertCurrent()).toThrow();
    expect(f.open).toThrow();
    await binding?.close();
  },
);

function coldOwner() {
  const d = deployment();
  const readCron = vi.fn(() => undefined);
  const hostServices: NonNullable<PluginRegistryParams["hostServices"]> = {
    get cron() {
      return readCron();
    },
  };
  const register = vi.fn((handle: { stop: () => void | Promise<void> }) => {
    cleanup.add(async () => {
      await handle.stop();
    });
  });
  const owner = vi.fn(() => d.options);
  const input = {
    owner,
    hostServices,
    config: d.config,
    scheduler: d.options.scheduler,
    currentRegistry: d.options.currentRegistry,
    register,
    inactive: false,
  };
  function prepare() {
    const lifecycle = prepareGatewayManagedTaskPublisher(input);
    if (!hostServices.managedTasks || !hostServices.managedContinuations) {
      throw new Error("Missing managed host");
    }
    const tasks = bindManagedTaskController(hostServices.managedTasks, d.record, () => {});
    hostServices.managedContinuations.bind(d.record, hostServices.managedTasks, () => {});
    const open = () => tasks?.managedFlows.bindSession({ sessionKey: ownerSessionKey });
    return { lifecycle, open };
  }
  return { ...d, input, hostServices, owner, register, prepare, readCron };
}
it("requires a published cold owner and never authorizes an inactive or staged instance", async () => {
  const d = coldOwner();
  expect(() => prepareGatewayManagedTaskPublisher({ ...d.input, inactive: true })).toThrow();
  expect(d.owner).toHaveBeenCalledTimes(0);
  expect(d.hostServices.managedTasks).toBeUndefined();
  const { lifecycle, open } = d.prepare();
  expect(() => prepareGatewayManagedTaskPublisher(d.input)).toThrow();
  lifecycle.assertServiceReloadAllowed(new Set(["unrelated"]));
  expect(() =>
    lifecycle.assertServiceReloadAllowed(new Set(["mergeguez-pr-lifecycle-recovery"])),
  ).toThrow("cold Gateway restart");
  expect(d.readCron).toHaveBeenCalledTimes(0);
  expect(d.hostServices.cron).toBeUndefined();
  expect(d.readCron).toHaveBeenCalledTimes(1);
  expect(open).toThrow();
  await expect(lifecycle.start(d.registry)).rejects.toThrow();
  d.publish();
  await expect(lifecycle.start(d.registry)).rejects.toThrow();
  expect(d.authorize).toHaveBeenCalledTimes(0);
  expect(open).toThrow();
});

it("refuses an authenticated grant for a different startup policy", async () => {
  const d = coldOwner();
  d.input.config = { ...d.config };
  const { lifecycle, open } = d.prepare();
  d.publish();
  await expect(lifecycle.start(d.registry)).rejects.toThrow();
  expect(d.authorize).toHaveBeenCalledTimes(1);
  expect(open).toThrow();
});

it("stops on retirement even when the same registry is published again", async () => {
  const d = coldOwner();
  const { lifecycle, open } = d.prepare();
  d.publish();
  await lifecycle.start(d.registry);
  expect(() => lifecycle.release()).toThrow("not joined");
  expect(await lifecycle.finish(Promise.resolve("joined"))).toBe("joined");
  lifecycle.release();
  const held = open();
  expect(held).toBeDefined();
  markPluginRegistryActive(d.registry);
  expect(() => held?.assertCurrent()).toThrow();
  expect(open).toThrow();
  expect(d.hostServices.managedTasks?.admit(d.record)).toBeUndefined();
  await held?.close();
  await lifecycle.stop();
});

it("revokes retained access when a required recovery service fails", async () => {
  const d = coldOwner();
  const { lifecycle, open } = d.prepare();
  d.publish();
  await lifecycle.start(d.registry);
  const held = open();
  expect(held).toBeDefined();
  await expect(lifecycle.finish(Promise.reject(new Error("recovery failed")))).rejects.toThrow(
    "recovery failed",
  );
  expect(() => held?.assertCurrent()).toThrow();
  expect(open).toThrow();
  await held?.close();
});

it("retains shutdown before registration and rejects an activation racing close", async () => {
  const d = coldOwner();
  const { lifecycle, open } = d.prepare();
  expect(d.register).toHaveBeenCalledTimes(1);
  const registration = d.register.mock.calls[0]?.[0];
  if (!registration) {
    throw new Error("Missing publisher shutdown registration");
  }
  d.publish();
  const pending = lifecycle.start(d.registry);
  const failed = expect(pending).rejects.toThrow();
  const stopped = registration.stop();
  expect(open).toThrow();
  await failed;
  await stopped;
  expect(d.hostServices.managedTasks?.admit(d.record)).toBeUndefined();
});

it.each(["joined", "failed", "scope stopped"])(
  "holds overdue and newly scheduled publisher turns until recovery has %s",
  async (outcome) => {
    let wake: (() => void | Promise<void>) | undefined;
    const scheduler = new GatewayScheduler({
      clock: {
        now: () => 1000,
        monotonicNow: () => 1000,
        arm(run) {
          wake = run;
          return () => {
            if (wake === run) {
              wake = undefined;
            }
          };
        },
      },
    });
    const startup = createManagedPublisherStartupScheduler(scheduler);
    const scope = startup.scheduler.scope();
    const delivered = vi.fn();
    scope.schedule({ id: "restored", atMs: 100, run: () => delivered("restored") });
    scope.schedule({ id: "new", atMs: 1000, run: () => delivered("new") });
    if (!wake) {
      throw new Error("Expected a due clock wake");
    }
    const pending = wake();
    await Promise.resolve();
    expect(delivered).toHaveBeenCalledTimes(0);
    if (outcome === "joined") {
      startup.release();
    } else if (outcome === "failed") {
      startup.cancel();
    } else {
      await scope.stop();
      startup.release();
    }
    await pending;
    expect(delivered.mock.calls).toEqual(outcome === "joined" ? [["restored"], ["new"]] : []);
    await scope.stop();
    await scheduler.stop();
  },
);

it("delivers all thirteen webhook operations only after verified startup and separate action admission", async () => {
  const key = "agent:main:webhook";
  const controllerId = "webhooks/review";
  const d = coldOwner();
  let receive: Parameters<ManagedTaskWebhookTransport["subscribe"]>[0] | undefined;
  const detach = vi.fn();
  let approved = true;
  let readOnly = false;
  let legacy = false;
  let wrongController = false;
  let retained: (() => void) | undefined;
  const mockOwners: string[] = [];
  const signed = new Map<symbol, string>();
  const webhook: ManagedTaskWebhookTransport = {
    subscribe(handler) {
      receive = handler;
      return detach;
    },
    async authenticate(token) {
      if (typeof token !== "symbol") {
        return undefined;
      }
      const body = signed.get(token);
      if (!body) {
        return undefined;
      }
      return {
        body,
        routeId: "review",
        sender: "test",
        deliveryId: token.description ?? "",
        assertCurrent() {
          if (!approved) {
            throw new Error("revoked");
          }
        },
        async authorize(action, guard) {
          retained = guard;
          if (action.action === "run_task" && action.runId !== "recorded") {
            return undefined;
          }
          return {
            authority: {
              ownerKey: key,
              controllerId: wrongController ? continuationController : controllerId,
              access: readOnly ? "read" : "control",
              legacyOwnerObservation: legacy,
              assertCurrent() {
                if (!approved) {
                  throw new Error("inactive");
                }
              },
              assertOwnerSelection() {
                throw new Error("no capacity authority");
              },
            },
            summarize(tasks) {
              return tasks.length;
            },
            extension: {
              ownerKey: key,
              controllerId,
              assertCurrent: guard,
              async requestCancel({ flowId, expectedRevision }) {
                guard();
                if (recorded?.flowId !== flowId || expectedRevision !== recorded.revision) {
                  throw new Error("wrong cancellation");
                }
                mockOwners.push("request");
                return { applied: true, flow: { ...recorded, cancelRequestedAt: 123 } };
              },
              async cancel({ flowId }) {
                guard();
                if (recorded?.flowId !== flowId || !mockOwners.includes("request")) {
                  throw new Error("wrong task");
                }
                mockOwners.push("cancel");
                return { found: true, cancelled: true, flow: { ...recorded, status: "cancelled" } };
              },
              async recordRun(input) {
                guard();
                if (recorded?.flowId !== input.flowId || input.runId !== "recorded") {
                  throw new Error("no receipt");
                }
                mockOwners.push("record");
                return {
                  created: true,
                  flow: recorded,
                  task: {
                    id: "recorded-task",
                    runtime: input.runtime,
                    runId: input.runId,
                    ownerKey: key,
                    parentFlowId: input.flowId,
                    task: input.task,
                    status: "running",
                    scopeKind: "session",
                    notifyPolicy: "silent",
                    deliveryStatus: "pending",
                    createdAt: 123,
                  },
                };
              },
            },
          };
        },
      };
    },
  };
  const original = d.authorize.getMockImplementation();
  if (!original) {
    throw new Error("missing fixture");
  }
  d.authorize.mockImplementation((record) => {
    const grant = original(record);
    return grant && { ...grant, webhook };
  });
  const { lifecycle } = d.prepare();
  d.publish();
  await lifecycle.start(d.registry);
  expect(receive).toBeUndefined();
  expect(() => lifecycle.release()).toThrow();
  await lifecycle.finish(Promise.resolve());
  expect(receive).toBeUndefined();
  lifecycle.release();
  const request = async (action: unknown, deliveryId = "delivery-" + String(signed.size)) => {
    if (!receive) {
      throw new Error("no webhook");
    }
    const token = Symbol(deliveryId);
    signed.set(token, JSON.stringify(action));
    return await receive(token);
  };
  if (!receive) {
    throw new Error("missing subscriber");
  }
  await expect(receive({ body: "{}", sender: "test" })).rejects.toThrow("unavailable");
  const create = { action: "create_flow", goal: "synthetic" };
  for (const body of [
    { action: "unknown" },
    { ...create, ownerKey: key },
    { ...create, controllerId: continuationController },
    { ...create, nativeWorkerGrant: {} },
    { ...create, goal: "x".repeat(256 * 1024) },
  ]) {
    await expect(request(body)).rejects.toThrow("unavailable");
  }
  await expect(request(create, "")).rejects.toThrow("unavailable");
  wrongController = true;
  await expect(request(create)).rejects.toThrow("unavailable");
  wrongController = false;
  legacy = true;
  await expect(request(create)).rejects.toThrow("unavailable");
  legacy = false;
  readOnly = true;
  await expect(request(create)).rejects.toThrow("unavailable");
  readOnly = false;
  const initial = await request(create, "first");
  expect(initial).toMatchObject({ controllerId, ownerKey: key, revision: 0 });
  if (!initial || typeof initial !== "object" || !("flowId" in initial)) {
    throw new Error("missing flow");
  }
  const { flowId } = initial;
  await expect(request(create, "first")).resolves.toMatchObject({ flowId, deduplicated: true });
  await expect(request({ ...create, goal: "changed" }, "first")).rejects.toThrow("unavailable");
  readOnly = true;
  expect(await request({ action: "get_flow", flowId })).toMatchObject({ flowId });
  expect(await request({ action: "find_latest_flow" })).toMatchObject({ flowId });
  expect(await request({ action: "list_flows" })).toHaveLength(1);
  expect(await request({ action: "resolve_flow", token: key })).toMatchObject({ flowId });
  expect(await request({ action: "get_task_summary", flowId })).toBe(0);
  expect(retained).toThrow("unavailable");
  await expect(request({ action: "cancel_flow", flowId })).rejects.toThrow("unavailable");
  readOnly = false;
  expect(await request({ action: "set_waiting", flowId, expectedRevision: 0 })).toMatchObject({
    applied: true,
    flow: { status: "waiting" },
  });
  expect(await request({ action: "resume_flow", flowId, expectedRevision: 0 })).toMatchObject({
    applied: false,
    code: "revision_conflict",
  });
  expect(await request({ action: "resume_flow", flowId, expectedRevision: 1 })).toMatchObject({
    applied: true,
    flow: { status: "queued" },
  });
  expect(
    await request({ action: "resume_flow", flowId, expectedRevision: 2, status: "running" }),
  ).toMatchObject({
    applied: true,
    flow: { status: "running" },
  });
  expect(await request({ action: "finish_flow", flowId, expectedRevision: 3 })).toMatchObject({
    applied: true,
    flow: { status: "succeeded" },
  });
  const second = await request(create);
  if (!second || typeof second !== "object" || !("flowId" in second)) {
    throw new Error("missing second flow");
  }
  expect(
    await request({ action: "fail_flow", flowId: second.flowId, expectedRevision: 0 }),
  ).toMatchObject({ applied: true, flow: { status: "failed" } });
  const recorded = (await request(create)) as ManagedTaskFlowRecord;
  const run = {
    action: "run_task",
    flowId: recorded.flowId,
    runtime: "subagent",
    task: "record only",
  };
  await expect(request(run)).rejects.toThrow("unavailable");
  await expect(request({ ...run, runId: "not-approved" })).rejects.toThrow("unavailable");
  expect(mockOwners).toHaveLength(0);
  expect(await request({ ...run, runId: "recorded" })).toMatchObject({
    created: true,
    task: { taskId: "recorded-task" },
  });
  expect(
    await request({ action: "request_cancel", flowId: recorded.flowId, expectedRevision: 0 }),
  ).toMatchObject({ applied: true });
  expect(await request({ action: "cancel_flow", flowId: recorded.flowId })).toMatchObject({
    cancelled: true,
  });
  expect(mockOwners).toEqual(["record", "request", "cancel"]);
  approved = false;
  await expect(request(create)).rejects.toThrow("unavailable");
  approved = true;
  d.policy.enabled = false;
  await expect(request(create)).rejects.toThrow("unavailable");
  d.policy.enabled = true;
  await expect(request(create)).rejects.toThrow("unavailable");
  await lifecycle.stop();
  expect(detach).toHaveBeenCalledTimes(1);
  await expect(request(create)).rejects.toThrow("unavailable");
});
