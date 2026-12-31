import { beforeEach, expect, it, vi } from "vitest";
import type { OpenClawConfig } from "../config/types.openclaw.js";
import type { PluginRecord } from "../plugins/registry-types.js";
import {
  continuationController,
  continuationPluginId,
} from "../tasks/managed-task-continuations.js";
import {
  bindPublisherAuthorization,
  type PublisherAuthorization,
} from "./managed-task-publisher-admission.js";
import type { OperatorAdmissionContext } from "./operator-admission.js";
import type { RestartRecoveryOperatorSource } from "./operator-run-recovery-source.codec.js";

const state = vi.hoisted(() => {
  const admission = { assertCurrent: vi.fn() };
  return { admission, capture: vi.fn(() => ({ admission })) };
});
// mock-isolation: Never open a real state database for a scope test.
vi.mock("../state/openclaw-state-worker-context.js", () => ({
  captureOpenClawStateWorkerContext: state.capture,
}));

const session = "agent:fixtureowner:main";
const record = { id: continuationPluginId } as PluginRecord;
const gateway = { getRuntimeConfig: () => ({}) } as OperatorAdmissionContext;
const source = Object.freeze({
  version: 1,
  agentId: "fixtureowner",
  sessionKey: session,
  sourceRunId: "fixture",
  snapshot: {},
}) as RestartRecoveryOperatorSource;
function fixture() {
  const policy = { ownerSessionKey: session };
  const config: OpenClawConfig = {
    plugins: { entries: { [continuationPluginId]: { enabled: true, config: policy } } },
  };
  const current = vi.fn(() => undefined);
  const original = vi.fn(() => ({ source, assertCurrent: current }));
  const bind = vi.fn(() => ({
    access: "read" as const,
    ownerKey: session,
    controllerId: continuationController,
    legacyOwnerObservation: false as const,
    assertCurrent: current,
    assertOwnerSelection: vi.fn(),
  }));
  const scope = Object.freeze({
    config,
    assertCurrent: current,
    owner: original,
    bindSessionAuthority: bind,
  });
  const authorizeScope = vi.fn(() => scope);
  const authorize = bindPublisherAuthorization({ authorizeScope }, config, gateway);
  return { policy, config, current, original, bind, scope, authorizeScope, authorize };
}

beforeEach(() => {
  vi.clearAllMocks();
});

it("retains the original outright refusal without capturing state", () => {
  const authorize = vi.fn(() => undefined);
  const select = bindPublisherAuthorization({ authorize }, {}, undefined);
  expect(select(record)).toBeUndefined();
  expect(authorize).toHaveBeenCalledWith(record);
  expect(state.capture).not.toHaveBeenCalled();
});

it("refuses absent Gateway context or competing issuers", () => {
  const { config, authorizeScope } = fixture();
  expect(() => bindPublisherAuthorization({ authorizeScope }, config, undefined)).toThrow(
    /retired/,
  );
  const mixed = { authorizeScope, authorize: () => undefined } as unknown as PublisherAuthorization;
  expect(() => bindPublisherAuthorization(mixed, config, gateway)).toThrow(/retired/);
  expect(authorizeScope).not.toHaveBeenCalled();
  expect(state.capture).not.toHaveBeenCalled();
});

it("retains a scoped refusal before state capture", () => {
  const { config } = fixture();
  const select = bindPublisherAuthorization({ authorizeScope: () => undefined }, config, gateway);
  expect(select(record)).toBeUndefined();
  expect(state.capture).not.toHaveBeenCalled();
});

it("rejects another registry record, configuration or supplied state", () => {
  const { authorize, config, scope, authorizeScope } = fixture();
  expect(() => authorize({ ...record, id: "other" })).toThrow(/retired/);
  expect(authorizeScope).not.toHaveBeenCalled();
  for (const invalid of [
    { ...scope },
    Object.freeze({ ...scope, config: {} }),
    Object.freeze({ ...scope, context: {} }),
  ]) {
    const issuer = { authorizeScope: () => invalid } as PublisherAuthorization;
    expect(() => bindPublisherAuthorization(issuer, config, gateway)(record)).toThrow(/retired/);
  }
  expect(state.capture).not.toHaveBeenCalled();
});

it("keeps state inside the Gateway and does not promote read access", () => {
  const { authorize, authorizeScope, original, bind } = fixture();
  const grant = authorize(record)!;
  expect(authorizeScope.mock.calls).toEqual([[record]]);
  expect(state.capture).toHaveBeenCalledOnce();
  expect(grant.context.admission).toBe(state.admission);
  expect(grant.bindSessionAuthority({ sessionKey: session }, "run").access).toBe("read");
  expect(bind.mock.calls).toEqual([[{ sessionKey: session }, "run"]]);
  const owner = grant.owner(session);
  expect(owner.source).toBe(source);
  expect(owner.context).toBe(gateway);
  expect(original.mock.calls).toEqual([[session]]);
});

it("refuses a different owner before contacting the issuer", () => {
  const { authorize, original, bind } = fixture();
  const grant = authorize(record)!;
  expect(() => grant.owner("agent:other:main")).toThrow(/retired/);
  expect(() => grant.bindSessionAuthority({ sessionKey: "agent:other:main" }, "flow")).toThrow(
    /retired/,
  );
  expect(bind).not.toHaveBeenCalled();
  expect(original).not.toHaveBeenCalled();
});

it("never substitutes an operator source when the issuer has none", () => {
  const { authorize, original } = fixture();
  original.mockImplementationOnce(() => {
    throw new Error("operator unavailable");
  });
  expect(() => authorize(record)!.owner(session)).toThrow("operator unavailable");
});

it("rechecks the live issuer and state for retained owner callbacks", () => {
  const { authorize, current, policy } = fixture();
  const grant = authorize(record)!;
  const held = grant.owner(session);
  current.mockImplementationOnce(() => {
    throw new Error("revoked");
  });
  expect(() => held.assertCurrent()).toThrow("revoked");
  state.admission.assertCurrent.mockImplementationOnce(() => {
    throw new Error("state retired");
  });
  expect(() => held.assertCurrent()).toThrow("state retired");
  policy.ownerSessionKey = "agent:other:main";
  expect(() => held.assertCurrent()).toThrow(/retired/);
});
