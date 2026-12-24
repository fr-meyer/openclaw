import { EventEmitter } from "node:events";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { acceptTriageContinuation } from "./triage-continuation.js";
import type { ManagedHandoffLease } from "./update-managed-service-handoff-lease-types.js";
import type { HandoffNativeLifetime } from "./update-managed-service-handoff-schema.js";
import { createManagedHandoffScopeReader } from "./update-managed-service-handoff-scope.js";

const mocks = vi.hoisted(() => ({
  create: vi.fn(),
  prepare: vi.fn(),
  readMembership: vi.fn(),
  realpath: vi.fn(),
}));

// mock-isolation: Admission reads only the synthetic identity, receipt and placement.
vi.mock("./update-managed-service-handoff-lease.js", async (original) => ({
  ...(await original<typeof import("./update-managed-service-handoff-lease.js")>()),
  createManagedHandoffLeaseStore: mocks.create,
  prepareManagedHandoffLeaseStore: mocks.prepare,
}));
vi.mock("node:fs", async (original) => {
  type NodeFs = typeof import("node:fs");
  const fs = await original<NodeFs & { default: NodeFs }>();
  return {
    ...fs,
    default: { ...fs.default, readFileSync: mocks.readMembership },
    realpathSync: mocks.realpath,
  };
});
vi.mock("node:child_process", async (original) => ({
  ...(await original<typeof import("node:child_process")>()),
  spawnSync: () => {
    throw new Error("Unexpected native query in managed continuation fixture");
  },
}));

const root = "/fixture/triage-root";
const group = "/fixture.slice/triage.scope";
const helper = { pid: 7101, startIdentity: "fixture-helper" };
const executor = { pid: 7102, startIdentity: "fixture-executor" };
const lifetime = {
  kind: "native",
  scope: "triage.scope",
  unit: "fixture.service",
  placement: { kind: "attached", invocation: "1".repeat(32) },
} satisfies HandoffNativeLifetime;
const payload = {
  version: 2,
  helper,
  executor,
  action: { kind: "triage", phase: "running", lifetime },
} as const;
const lease: ManagedHandoffLease = {
  ...payload,
  key: root,
  owner: "fixture-generation",
  payload: JSON.stringify(payload),
  updatedAt: 1,
};
const receipt = {
  type: "triage",
  version: 2,
  installRoot: root,
  owner: lease.owner,
  failure: {
    kind: "gateway-startup",
    phase: "fixture",
    error: "fixture",
    installationRoot: root,
    gateway: "preserve",
  },
};

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.clearAllTimers();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.resetAllMocks();
});

function createFixture(reply: unknown = receipt, initialMembership = "0::" + group) {
  let membership = initialMembership;
  const scope = createManagedHandoffScopeReader({});
  const scopeReceipt = {
    Id: lifetime.scope,
    LoadState: "loaded",
    ControlGroup: group,
    InvocationID: lifetime.placement.invocation,
  };
  mocks.realpath.mockImplementation((path: string) => {
    expect(path).toBe(root);
    return root;
  });
  mocks.readMembership.mockImplementation((path: string, encoding: string) => {
    expect(path).toBe("/proc/self/cgroup");
    expect(encoding).toBe("utf8");
    return membership;
  });
  const store = {
    processIdentity: vi.fn(() => helper),
    read: vi.fn((key: string) => (key === root ? { kind: "current", lease } : { kind: "absent" })),
    owns: vi.fn(
      (current: ManagedHandoffLease, role: string) => current === lease && role === "executor",
    ),
    isInNativeScope: vi.fn((current: HandoffNativeLifetime) =>
      scope.isInNativeScope(current, scopeReceipt),
    ),
    settle: vi.fn(),
    stopNative: vi.fn(),
  };
  mocks.create.mockReturnValue(store);
  mocks.prepare.mockResolvedValue(store);

  const events = new EventEmitter();
  const child = {
    ...process,
    env: { OPENCLAW_UPDATE_RUN_HANDOFF: "1" },
    pid: executor.pid,
    ppid: helper.pid,
    connected: true,
    on: events.on.bind(events),
    once: events.once.bind(events),
    removeListener: events.removeListener.bind(events),
    send: vi.fn((_message: unknown, callback: (error: null) => void) => {
      queueMicrotask(() => {
        callback(null);
        events.emit("message", reply);
      });
      return true;
    }),
    disconnect: vi.fn(() => {
      child.connected = false;
    }),
    kill: vi.fn(() => {
      throw new Error("Unexpected real process signal in managed continuation fixture");
    }),
  };
  vi.stubGlobal("process", child);
  return {
    store,
    setMembership: (value: string) => {
      membership = value;
    },
  };
}

const missingRoot: Record<string, unknown> = { ...receipt };
delete missingRoot.installRoot;

it.each([
  { label: "missing root", reply: missingRoot },
  { label: "wrong root", reply: { ...receipt, installRoot: "/fixture/other-root" } },
  { label: "wrong generation", reply: { ...receipt, owner: "fixture-older-generation" } },
  { label: "older receipt version", reply: { ...receipt, version: 1 } },
  { label: "unexpected field", reply: { ...receipt, extra: true } },
  { label: "revoked ownership", reply: receipt, revoked: true },
])("denies managed child admission for $label", async ({ reply, revoked }) => {
  const { store } = createFixture(reply);
  if (revoked) {
    store.owns.mockReturnValue(false);
  }

  await expect(acceptTriageContinuation()).rejects.toThrow();
  expect(store.isInNativeScope).not.toHaveBeenCalled();
  expect(store.settle).not.toHaveBeenCalled();
  expect(store.stopNative).not.toHaveBeenCalled();
  expect(lease.owner).toBe(receipt.owner);
});

it("revokes an admitted child when the lease is no longer current", async () => {
  const { store } = createFixture();
  const admission = await acceptTriageContinuation();
  if (!admission) {
    throw new Error("Expected the current fixture lease to admit its child");
  }
  expect(() => admission.assertCurrent()).not.toThrow();
  store.owns.mockReturnValue(false);

  expect(() => admission.assertCurrent()).toThrow();
  expect(admission.signal.aborted).toBe(true);
  expect(store.owns).toHaveBeenLastCalledWith(lease, "executor");
  expect(store.settle).toHaveBeenCalledWith(lease, "closing");
  await admission.finish("uncertain");
  expect(lease.owner).toBe(receipt.owner);
});

it.each([
  {
    format: "multiline v2",
    membership: "5:cpu:/other\n0::$GROUP\n2:memory:/other\n",
    admitted: true,
  },
  {
    format: "multiline v1",
    membership: "2:memory:/other\n7:name=systemd:$GROUP\n3:cpu:/other\n",
    admitted: true,
  },
  {
    format: "hybrid",
    membership: "0::/other\n7:name=systemd:$GROUP\n3:cpu:/other\n",
    admitted: true,
  },
  { format: "missing", membership: "", admitted: false },
  { format: "suffix lookalike", membership: "0::/prefix$GROUP\n", admitted: false },
  { format: "v1 suffix lookalike", membership: "7:name=systemd:/prefix$GROUP\n", admitted: false },
  { format: "descendant", membership: "0::$GROUP/child\n", admitted: false },
  { format: "wrong controller", membership: "2:cpu:$GROUP\n", admitted: false },
  { format: "controller list", membership: "2:cpu,name=systemd:$GROUP\n", admitted: false },
  { format: "malformed hierarchy", membership: "x:name=systemd:$GROUP\n", admitted: false },
  { format: "zero v1 hierarchy", membership: "0:name=systemd:$GROUP\n", admitted: false },
  { format: "nonzero v2 hierarchy", membership: "1::$GROUP\n", admitted: false },
  { format: "path whitespace", membership: "7:name=systemd:$GROUP \n", admitted: false },
])(
  "checks the managed child's own $format placement before admission",
  async ({ membership, admitted }) => {
    const { store } = createFixture(receipt, membership.replaceAll("$GROUP", group));
    const accepting = acceptTriageContinuation();
    const effect = vi.fn();
    if (admitted) {
      const admission = await accepting;
      if (!admission) {
        throw new Error("Expected the fixture scope to admit its child");
      }
      admission.assertCurrent();
      effect();
      expect(effect).toHaveBeenCalledOnce();
      expect(store.stopNative).not.toHaveBeenCalled();
      await admission.finish("closed");
      expect(store.settle).toHaveBeenLastCalledWith(lease, "closed");
    } else {
      await expect(accepting).rejects.toThrow("outside its native scope");
      expect(effect).not.toHaveBeenCalled();
      expect(store.settle).toHaveBeenLastCalledWith(lease, "uncertain");
      expect(store.stopNative).toHaveBeenCalledExactlyOnceWith(lease, true);
    }
    expect(store.isInNativeScope).toHaveBeenCalledWith(lifetime);
    expect(lease.owner).toBe(receipt.owner);
  },
);

it.each([
  { format: "v2 foreign path", membership: "0::/foreign.scope\n" },
  { format: "v1 suffix lookalike", membership: "7:name=systemd:/prefix$GROUP\n" },
  { format: "v1 descendant", membership: "7:name=systemd:$GROUP/child\n" },
])("revokes admission after $format placement loss", async ({ membership }) => {
  const { store, setMembership } = createFixture();
  const admission = await acceptTriageContinuation();
  if (!admission) {
    throw new Error("Expected the fixture scope to admit its child");
  }
  expect(() => admission.assertCurrent()).not.toThrow();

  setMembership(membership.replaceAll("$GROUP", group));
  const effect = vi.fn();
  expect(() => {
    admission.assertCurrent();
    effect();
  }).toThrow();
  expect(effect).not.toHaveBeenCalled();
  expect(admission.signal.aborted).toBe(true);
  expect(store.settle).toHaveBeenCalledWith(lease, "closing");
  expect(store.stopNative).toHaveBeenCalledExactlyOnceWith(lease, true);
  await admission.finish("uncertain");
  expect(store.settle).toHaveBeenLastCalledWith(lease, "uncertain");
  expect(lease.owner).toBe(receipt.owner);
});
