import { expect, it } from "vitest";
import { setRuntimeConfigSnapshot } from "../../config/runtime-snapshot.js";
import { upsertSessionEntryCore } from "../../config/sessions/session-accessor.js";
import type { OpenClawConfig } from "../../config/types.js";
import { bindScheduledExecutionContext } from "../../cron/execution-context-registry.js";
import { buildScheduledExecutionContext } from "../../cron/execution-context.js";
import { expectNoMainThreadSql as withoutMainThreadSql } from "../../test-utils/main-thread-sql-spies.test-support.js";
import { withOpenClawTestState } from "../../test-utils/openclaw-test-state.js";
import { createOperationalRunInstanceRef } from "../operational-run-instance.js";
import { assertAgentHarnessExecutionEnvironment } from "./execution-environment.js";
import type { AgentHarness } from "./types.js";

const harness: AgentHarness = {
  id: "fixture",
  label: "Fixture",
  executionEnvironment: "host-only",
  supports: () => ({ supported: true }),
  runAttempt: async () => {
    throw new Error("unused");
  },
};
const sandbox = { mode: "all" as const };
const check = (params: Parameters<typeof assertAgentHarnessExecutionEnvironment>[1]) =>
  expect(assertAgentHarnessExecutionEnvironment(harness, params));

async function createSession(
  sessionId: string,
  config: OpenClawConfig,
  entry: Parameters<typeof upsertSessionEntryCore>[1] = {},
) {
  const scope = { agentId: "main", sessionKey: `agent:main:${sessionId}` };
  const update = (value: Parameters<typeof upsertSessionEntryCore>[1]) =>
    upsertSessionEntryCore(scope, value);
  await update({ sessionId, updatedAt: 1, sandboxMode: "off", permissionMode: "full", ...entry });
  return { update, params: { ...scope, sessionId, permissionMode: "full" as const, config } };
}

it("reads native consent in the worker and observes a committed revocation", async () => {
  await withOpenClawTestState({ scenario: "minimal" }, async () => {
    setRuntimeConfigSnapshot({});
    const { params, update } = await createSession(
      "native-consent",
      { agents: { defaults: { sandbox } } },
      {
        agentRuntimeOverride: harness.id,
        nativeRuntimeConsent: harness.id,
      },
    );
    await withoutMainThreadSql(() => check(params).resolves.toBe(true));
    await update({ sandboxMode: undefined, nativeRuntimeConsent: undefined });
    await withoutMainThreadSql(() => check(params).rejects.toThrow("outside the sandbox"));
  });
});

it("evaluates agent-scoped remembered consent each turn without copying it into the session", async () => {
  await withOpenClawTestState({ scenario: "minimal" }, async () => {
    const config = {
      agents: {
        defaults: { sandbox },
        entries: { main: { nativeRuntimeConsent: ["fixture"] } },
      },
    };
    setRuntimeConfigSnapshot(config);
    const { params, update } = await createSession("remembered-native", config);
    await check(params).resolves.toBe(true);
    for (const overrides of [{ toolsAllow: ["read"] }, { disableTools: true }]) {
      await check({ ...params, ...overrides }).resolves.not.toBe(true);
    }
    await check({ ...params, permissionMode: "guarded" }).rejects.toThrow("requires Full access");
    await update({ sandboxMode: undefined });
    await check(params).rejects.toThrow("outside the sandbox");
    await update({ sandboxMode: "off" });
    config.agents.entries.main.nativeRuntimeConsent = [];
    await check(params).resolves.toBe(false);
  });
});

it("applies remembered consent to a scheduled owner run with no tool cap", async () => {
  await withOpenClawTestState({ scenario: "minimal" }, async () => {
    const config = { agents: { entries: { main: { nativeRuntimeConsent: ["fixture"] } } } };
    setRuntimeConfigSnapshot(config);
    const { params } = await createSession("scheduled-native", config, {
      sandboxMode: undefined,
      permissionMode: undefined,
    });
    const scheduled = {
      ...params,
      trigger: "cron" as const,
      permissionMode: undefined,
      toolsAllow: ["*"],
      scheduledToolPolicy: { version: 1 as const, mode: "trusted" as const },
    };
    await check(scheduled).resolves.toBe(true);
    for (const overrides of [
      { senderIsOwner: false },
      { trigger: "event" as const },
      { trigger: undefined },
      { toolsAllow: ["exec"] },
      { toolsAllow: [] },
      {
        scheduledToolPolicy: {
          ...scheduled.scheduledToolPolicy,
          execTarget: { host: "gateway" as const, ask: "always" as const },
        },
      },
    ]) {
      await check({ ...scheduled, ...overrides }).resolves.toBe(false);
    }
    await check({ ...params, permissionMode: undefined }).resolves.toBe(false);
  });
});

it("requires an admitted owner for implicit account schedule consent", async () => {
  await withOpenClawTestState({ scenario: "minimal" }, async () => {
    const config = { agents: { entries: { main: { nativeRuntimeConsent: [harness.id] } } } };
    setRuntimeConfigSnapshot(config);
    const { params, update } = await createSession("scheduled-account", config);
    const ownerSessionKey = "agent:main:dashboard:parent";
    const policy = {
      version: 1,
      mode: "account",
      ownerSessionKey,
      ownerAccountId: "default",
    } as const;
    const run = createOperationalRunInstanceRef("scheduled-run");
    const scheduled = {
      ...params,
      trigger: "cron" as const,
      toolsAllow: ["*"],
      scheduledToolPolicy: policy,
      admittedRunContext: { operationalRunInstance: run },
    };
    for (const linked of [false, true]) {
      const result = buildScheduledExecutionContext(
        {
          id: "account-job",
          sessionTarget: "isolated",
          payload: { kind: "agentTurn", message: "summarize", toolsAllow: ["*"] },
          owner: { sessionKey: ownerSessionKey, accountId: "default" },
          scheduledToolPolicy: policy,
          ...(linked
            ? {
                sourceConversation: { sessionKey: ownerSessionKey, sessionId: "parent" },
                ownerProfileId: "owner",
              }
            : {}),
        },
        {
          trigger: "cron",
          occurrence: { runId: run.runId, executionRevision: "1" },
          agentId: "main",
          runSessionKey: params.sessionKey,
          agentMainSessionKey: "agent:main:main",
          agentSandboxMode: "off",
          parentRow: { sessionId: "parent", archived: false, sandboxRequired: false },
          ...(linked ? { requesterCheck: { owner: true } } : {}),
        },
      );
      if (result.status !== "ready") {
        throw new Error("Expected a ready scheduled run");
      }
      const unbind = bindScheduledExecutionContext(run, {
        ...result.facts,
        assertCurrent() {},
        assertOwnerCurrent() {},
      });
      try {
        await check(scheduled).resolves.toBe(linked);
        await check({ ...scheduled, senderIsOwner: false }).resolves.toBe(false);
        await update({ permissionMode: undefined, sandboxMode: undefined });
        await check({ ...scheduled, permissionMode: undefined }).resolves.toBe(linked);
        await update({ permissionMode: "full", sandboxMode: "off" });
      } finally {
        unbind();
      }
      await check(scheduled).resolves.toBe(false);
    }
  });
});
