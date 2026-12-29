import { expectDefined } from "@openclaw/normalization-core";
import { expect, it, vi } from "vitest";
import { setRuntimeConfigSnapshot } from "../../../config/runtime-snapshot.js";
import { replaceSessionEntrySync } from "../../../config/sessions/session-accessor.sqlite-entry.js";
import { resolveSessionStorePathForScope } from "../../../config/sessions/session-store-path.js";
import {
  getSessionStateVersion,
  listSessionStateEventsSince,
  recordSessionStateEventsAsync,
} from "../../../sessions/session-state-events.js";
import { withOpenClawTestState } from "../../../test-utils/openclaw-test-state.js";
import { SessionManager } from "../../sessions/session-manager.js";
import { makeAgentAssistantMessage } from "../../test-helpers/agent-message-fixtures.js";
import {
  compactSessionStateChanges,
  formatSessionStateChanges,
} from "../../tools/session-status-state-changes.js";
import { SUBAGENT_ENDED_REASON_ERROR } from "./subagent-lifecycle-events.js";
import { createSubagentRegistryCompletionRuntime } from "./subagent-registry-completion-runtime.js";
import {
  createLifecycleControllerFixture,
  createRunEntry,
} from "./subagent-registry-lifecycle-controller.test-support.js";
import {
  loadSubagentRegistryFromSqlite,
  saveSubagentRegistryChangesToSqlite,
} from "./subagent-registry-state.fixture.test-support.js";
import { settleRestartInterruptedSubagentRun } from "./subagent-registry-sweep-settle.js";
import { observeRootWork } from "./subagent-registry.browser-cleanup.test-support.js";

it.each(["unconfirmed", "confirmed", "failed", "unverified"] as const)(
  "records the correct child session history (%s)",
  (result) =>
    withOpenClawTestState({ scenario: "minimal" }, async () => {
      setRuntimeConfigSnapshot({});
      const child = {
        agentId: "main",
        sessionKey: "agent:main:subagent:history",
        sessionId: "history-child",
      };
      const scope = { ...child, storePath: resolveSessionStorePathForScope(child) };
      const identity = { sessionId: child.sessionId, lifecycleRevision: "history-revision" };
      replaceSessionEntrySync(scope, { ...identity, updatedAt: 2_000 });
      const entry = createRunEntry({
        runId: "history-run",
        childAgentId: child.agentId,
        childSessionKey: child.sessionKey,
        childSessionIdentity: result === "unverified" ? { sessionId: child.sessionId } : identity,
        spawnMode: "session",
        expectsCompletionMessage: true,
        execution: {
          status: "running",
          transcriptTarget: scope,
        },
      });
      const { runId } = entry;
      if (result === "confirmed") {
        const transcript = await SessionManager.openAsync(scope);
        // The persisted terminal record extends the assistant message with run metadata.
        const terminalMessage = {
          ...makeAgentAssistantMessage({
            content: [{ type: "text", text: "Done" }],
            stopReason: "stop",
            timestamp: 3_000,
          }),
          __openclaw: { runId, runTerminal: true },
        };
        await transcript.appendMessageAsync(terminalMessage);
      }
      // A failed history read can return an empty page. Anchor both sessions before settlement.
      const [start, parentStart] = await recordSessionStateEventsAsync(
        [child.sessionKey, entry.requesterSessionKey].map((sessionKey) => ({
          sessionKey,
          agentId: child.agentId,
          kind: "created" as const,
          actorType: "system" as const,
          summary: "session created",
        })),
      );
      const since = expectDefined(start, "child history start").sequence;
      expect(parentStart?.sequence).toBeGreaterThan(0);
      const runs = new Map([[runId, entry]]);
      saveSubagentRegistryChangesToSqlite(runs, [runId]);
      const controller = createLifecycleControllerFixture(
        { entry, runs, realWorker: true },
        {
          callGateway: async () => {
            throw new Error("Unexpected Gateway call");
          },
          cleanupBrowserSessionsForLifecycleEnd: vi.fn(async () => {}),
          ownersByEntry: new Map(),
        },
      );
      const retryTimers = new Set<ReturnType<typeof setTimeout>>();
      const runtime = createSubagentRegistryCompletionRuntime({
        runs,
        retryTimers,
        resumed: new Set(),
        completeSubagentRun: controller.completeSubagentRun,
        resumeRun() {
          throw new Error("Unexpected retry");
        },
      });
      try {
        const drain = observeRootWork();
        try {
          if (result === "failed") {
            await controller.completeSubagentRun({
              runId,
              triggerCleanup: true,
              reason: SUBAGENT_ENDED_REASON_ERROR,
              outcome: { status: "error", error: "Worker stopped" },
              terminalReply: { disposition: "empty" },
            });
          } else {
            expect(
              await settleRestartInterruptedSubagentRun({
                runId,
                entry,
                complete: runtime.completeSubagentRunWithRecovery,
              }),
            ).toBe(true);
          }
        } finally {
          await drain();
        }
        expect(retryTimers.size).toBe(0);
        const success = result === "confirmed";
        const stored = loadSubagentRegistryFromSqlite().get(runId);
        expect(stored?.execution).toMatchObject({
          status: "terminal",
          outcome: { status: success ? "ok" : "error" },
        });
        expect(stored?.endedReason).toBe(
          result === "failed"
            ? "subagent-error"
            : success
              ? "subagent-complete"
              : "gateway-restart",
        );
        const parent = await listSessionStateEventsSince(entry.requesterSessionKey, "main", 0);
        expect(parent.events).toEqual([parentStart]);
        const changes = await listSessionStateEventsSince(child.sessionKey, child.agentId, since);
        expect(changes.earliestAvailableSequence).toBe(since);
        const stateVersion = await getSessionStateVersion(child.sessionKey, child.agentId);
        if (result === "unverified") {
          expect(changes.events).toEqual([]);
          expect(stateVersion).toBe(since);
          return;
        }
        expect(stateVersion).toBeGreaterThan(since);
        const summary =
          result === "failed"
            ? "child run failed"
            : success
              ? "child run completed"
              : "Gateway restarted. Child run outcome unknown. Check the worker before retrying.";
        expect(changes.events).toMatchObject([
          {
            runId,
            sessionKey: child.sessionKey,
            agentId: child.agentId,
            actorType: "system",
            sequence: stateVersion,
            kind: success ? "run_completed" : "run_failed",
          },
        ]);
        expect(changes.events[0]?.payload).toEqual(success ? undefined : { outcome: "error" });
        const stateChanges = compactSessionStateChanges(changes);
        expect(
          await listSessionStateEventsSince(child.sessionKey, child.agentId, stateVersion),
        ).toMatchObject({ events: [], earliestAvailableSequence: since });
        expect(stateChanges.events[0]?.summary).toBe(changes.events[0]?.summary);
        expect(stateChanges.events[0]?.payload).toEqual(changes.events[0]?.payload);
        expect(formatSessionStateChanges({ stateChanges, stateVersion })).toContain(summary);
        expect(changes.events[0]?.summary).toBe(summary);
      } finally {
        for (const timer of retryTimers) {
          clearTimeout(timer);
        }
        controller.clearRuntimeState();
      }
    }),
);
