import { validateQuestionRequestParams } from "../../packages/gateway-protocol/src/index.js";
// Operator consent belongs to this Gateway process and expires at shutdown.
// All dependencies here are native source modules. No endpoint, plugin API,
// global singleton, session write, persistent enrollment or automatic opt-in.
import {
  assertAdmittedRunOperatorAuthority,
  getAdmittedRunDelegatedAuthority,
  readAdmittedRunOperatorAuthority,
  resolveAdmittedRunActiveAssertion,
} from "../agents/admitted-run-context.js";
import { captureScheduledOperatorSource } from "../agents/operator-run-recovery-source.js";
import {
  captureSessionEventTargetForHost,
  assertSessionEventTargetCurrent,
} from "../auto-reply/reply/session-event-target.js";
import { withSessionEntryReadOnlyInWorker } from "../config/sessions/session-entry-read-runtime.js";
import {
  getAgentRunContext,
  registerAgentRunDelegatedAuthorityClosedHandler,
} from "../infra/agent-run-registry.js";
import {
  sessionChanges,
  sessionChangeScopeAffectsStoredRows,
} from "../sessions/session-row-changes.js";
import { operatorScopeSatisfied } from "../shared/operator-scope-compat.js";
import {
  onUserProfilesChanged,
  readUserProfileAliasRevision,
  readUserProfileVersion,
} from "../state/user-profile-events.js";
import {
  continuationController,
  continuationPluginId,
} from "../tasks/managed-task-continuations.js";
import { captureAgentTurnPrincipal } from "./agent-turn/principal.js";
import { readGatewayAccessRevision } from "./gateway-access-revision.js";
import { isPromptPublisherOperator } from "./managed-task-publisher-invocation.js";
import { prepareGatewayOperatorRunAuthority } from "./operator-run-authority.js";
import { restoreScheduledAutomationOperator } from "./operator-run-recovery.js";
import { questionShapeError } from "./question-validation.js";
import { canManageSessionSharing, resolveSessionSharingRole } from "./session-sharing-policy.js";

function need(ok) {
  if (!ok) {
    throw new Error("Publisher enrollment unavailable or retired");
  }
}
const choice = "Authorize this publisher";
const write = "operator.write";

// Trusted creation is an explicit Gateway bootstrap operation. Never export the
// resulting object to a plugin, tool, turn, session or serialized response.
export function createNativePublisherConsent({ context, deployment, policy }) {
  need(policy?.enabled === true && Object.isFrozen(policy) && Object.isFrozen(deployment));
  const { agentId, sessionKey } = policy;
  const { sourceCommit, imageDigest } = deployment.approvedRelease;
  const { sourceDigest, webhook, signal } = deployment;
  need(
    typeof agentId === "string" &&
      /^[a-z0-9][a-z0-9_-]{0,63}$/.test(agentId) &&
      typeof sessionKey === "string" &&
      sessionKey.startsWith("agent:" + agentId + ":") &&
      /^[a-zA-Z0-9:_-]{1,256}$/.test(sessionKey) &&
      /^[a-f0-9]{40}$/.test(sourceCommit) &&
      /^sha256:[a-f0-9]{64}$/.test(imageDigest) &&
      /^[a-f0-9]{64}$/.test(sourceDigest) &&
      signal instanceof AbortSignal &&
      !signal.aborted &&
      context.questionManager,
  );
  const manager = context.questionManager;
  const shared = context.sharedGatewaySessionGenerationState;
  need(typeof shared?.onInvalidated === "function");
  const config = context.getRuntimeConfig();
  const verifyDeployment = () => {
    need(
      !signal.aborted &&
        context.questionManager === manager &&
        context.getRuntimeConfig() === config &&
        context.sharedGatewaySessionGenerationState === shared,
    );
    need(deployment.assertCurrent() === undefined);
    const live = deployment.readVerifiedRelease();
    need(
      live?.imageRoot === deployment.imageRoot &&
        live.sourceCommit === sourceCommit &&
        live.imageDigest === imageDigest &&
        !signal.aborted,
    );
  };
  verifyDeployment();
  let stopped = false;
  let pending;
  let held;

  function revoke() {
    const request = pending;
    const active = held;
    pending = undefined;
    held = undefined;
    request?.abort();
    active?.retire();
  }

  function close() {
    stopped = true;
    signal.removeEventListener("abort", close);
    revoke();
  }
  signal.addEventListener("abort", close, { once: true });

  // Only the deployment integration receives this provider. No capture port
  // accepts source material, precomputed answers, profile IDs, or proposed grants.
  const provider = Object.freeze({
    currentEnrollment() {
      if (!held) {
        return undefined;
      }
      const selected = held;
      selected.lease.assertCurrent(selected.lease.source);
      return selected === held ? selected.lease : undefined;
    },
  });

  async function requestEnrollment({
    client,
    principal,
    active,
    sourceAuthority,
    hasCurrentClientAuthority,
  }) {
    need(!stopped && !pending && !held && active && client);
    const request = new AbortController();
    pending = request;
    let verified;
    let restored;
    let question;
    let answerOpen = true;
    let stopWatchingRun;
    const subscriptions = [];
    const stopWatching = () => {
      for (const unsubscribe of subscriptions.splice(0)) {
        unsubscribe();
      }
    };
    const cancel = () => {
      if (question && manager.get(question.id)?.status === "pending") {
        manager.cancel(question.id);
      }
    };
    request.signal.addEventListener("abort", cancel, { once: true });
    try {
      const assertRun = resolveAdmittedRunActiveAssertion(active, request.signal);
      const delegated = getAdmittedRunDelegatedAuthority(active);
      const authority = readAdmittedRunOperatorAuthority(active);
      const runId = active.operationalRunInstance?.runId;
      const expected = getAgentRunContext(runId);
      const connectionId = client.connId;
      const profile = client.authenticatedUserProfile?.profileId;
      need(assertRun && delegated && authority && expected && profile && connectionId && runId);
      // Keep the admitted permission ceiling. Changes invalidate this question
      // or enrollment without deciding new permissions for the running turn.
      const profileVersion = readUserProfileVersion();
      const aliasRevision = readUserProfileAliasRevision();
      const accessRevision = readGatewayAccessRevision();
      const guardPolicy = (grant) => {
        verifyDeployment();
        assertAdmittedRunOperatorAuthority(grant);
        const agents = grant.rolePolicy?.agents;
        need(
          !grant.signal?.aborted &&
            grant.profileId === profile &&
            grant.scopes.includes(write) &&
            (agents === undefined || agents === "*" || agents.includes(agentId)) &&
            readUserProfileVersion() === profileVersion &&
            readUserProfileAliasRevision() === aliasRevision &&
            readGatewayAccessRevision() === accessRevision,
        );
      };
      const assertCurrent = () => {
        guardPolicy(authority);
        need(!stopped && pending === request && !request.signal.aborted);
        assertRun();
        need(
          readAdmittedRunOperatorAuthority(active) === authority &&
            getAgentRunContext(runId) === expected &&
            expected.agentId === agentId &&
            expected.sessionKey === sessionKey &&
            expected.sessionId &&
            !client.invalidated &&
            client.connId === connectionId &&
            client.authenticatedUserProfile?.profileId === profile &&
            context.getClientConnIds((candidate) => candidate === client).has(connectionId) &&
            isPromptPublisherOperator(client, principal) &&
            (client.connect.role ?? "operator") === "operator" &&
            operatorScopeSatisfied(write, client.connect.scopes ?? []) &&
            client.authenticatedUserProfile === principal.authenticatedUserProfile,
        );
      };
      assertCurrent();
      stopWatchingRun = registerAgentRunDelegatedAuthorityClosedHandler((closed) => {
        if (closed === delegated) {
          request.abort();
        }
      });
      // A profile alone cannot rebind an active run to a different connection.
      verified = await prepareGatewayOperatorRunAuthority({
        client: captureAgentTurnPrincipal(client),
        context,
        agentId,
        sourceAuthority,
        hasCurrentClientAuthority,
      });
      assertCurrent();
      need(
        verified &&
          verified.authority.source === authority.source &&
          verified.authority.profileId === profile &&
          verified.authority.scopes.includes(write),
      );
      const target = await captureSessionEventTargetForHost(agentId, sessionKey, {
        operatorAuthority: authority,
        requiredQueuedStartScope: write,
        assertCurrent,
        producerPolicy: { toolsAllow: ["mergeguez_pr_lifecycle"] },
      });
      assertCurrent();
      need(
        target.sessionKey === sessionKey &&
          target.agentId === agentId &&
          target.sessionId === expected.sessionId &&
          target.lifecycleRevision,
      );
      // Retire pending and retained evidence on an indeterminate or replaced binding.
      const changed = () => {
        if (pending === request) {
          request.abort();
        }
        if (held?.request === request) {
          held.retire();
        }
      };
      subscriptions.push(
        shared.onInvalidated(authority.sharedGeneration, changed, authority.authPolicy),
        onUserProfilesChanged(changed),
        sessionChanges.subscribeFacts((change) => {
          if ("all" in change) {
            if (sessionChangeScopeAffectsStoredRows(change)) {
              changed();
            }
            return;
          }
          if (change.sessionKey !== sessionKey || (change.agentId && change.agentId !== agentId)) {
            return;
          }
          if (
            change.factsInvalidated === true ||
            (change.facts && !["unchanged", "participants", "category"].includes(change.facts.kind))
          ) {
            changed();
          }
        }),
      );
      const matches = (entry) =>
        entry?.sessionId === target.sessionId &&
        entry.lifecycleRevision === target.lifecycleRevision &&
        entry.createdActor?.type === "human" &&
        entry.createdActor.source === "profile" &&
        entry.createdActor.id === profile &&
        !entry.incognito &&
        !entry.acp &&
        !entry.pluginOwnerId &&
        !entry.cronRunContinuation &&
        canManageSessionSharing(
          resolveSessionSharingRole({
            cfg: config,
            client,
            isMember: false,
            target: {
              agentId,
              canonicalKey: sessionKey,
              storePath: target.storePath,
              storeKey: sessionKey,
              storeKeys: [sessionKey],
              entry,
            },
          }),
        );
      const readEntry = async () => {
        assertCurrent();
        assertSessionEventTargetCurrent(target);
        const entry = await withSessionEntryReadOnlyInWorker(
          { agentId, sessionKey, storePath: target.storePath },
          assertCurrent,
          async (read) => {
            need(read.ok && matches(read.value));
            return read.value;
          },
        );
        assertCurrent();
        return entry;
      };
      await readEntry();
      const requesterActive = () => {
        try {
          assertCurrent();
          return true;
        } catch {
          return false;
        }
      };
      const authorizeClient = (recipient, selected) => {
        try {
          if (!answerOpen || recipient !== client || !requesterActive()) {
            return false;
          }
          return (
            selected === undefined ||
            (selected?.canonicalKey === sessionKey &&
              selected.agentId === agentId &&
              matches(selected.entry))
          );
        } catch {
          return false;
        }
      };
      const questions = [
        {
          questionId: "publisher",
          header: "Publisher",
          question:
            "Enable Mergeguez review delivery for " +
            sessionKey +
            " on release " +
            sourceCommit +
            " (" +
            imageDigest +
            ")? It can control this session's review flows and read its runs. " +
            "Authorization ends on revocation or Gateway shutdown. This does not authorize merging a pull request.",
          options: [{ label: "Deny" }, { label: choice }],
          multiSelect: false,
          isOther: false,
          isSecret: false,
        },
      ];
      need(
        validateQuestionRequestParams({ agentId, sessionKey, questions }) &&
          !questionShapeError(questions, { allowPlainSecretQuestions: false, validateUrls: true }),
      );
      // Session routing is used for native owner authorization only. There is no
      // session message, agent event, plugin callback or general broadcast.
      question = manager.request({
        agentId,
        sessionKey,
        questions,
        timeoutMs: 120000,
        authorizeClient,
        isRequesterActive: requesterActive,
        requesterRun: active.operationalRunInstance,
      });
      assertCurrent();
      context.broadcastToConnIds("question.requested", question, new Set([connectionId]), {
        questionRecipient: authorizeClient,
      });
      const response = await manager.waitAnswer(question.id);
      answerOpen = false;
      assertCurrent();
      need(
        response.status === "answered" &&
          response.answers.answers.publisher?.length === 1 &&
          response.answers.answers.publisher[0] === choice,
      );
      const entry = await readEntry();
      const source = captureScheduledOperatorSource({
        authority,
        entry,
        agentId,
        sessionKey,
        sourceRunId: runId,
      });
      assertCurrent();
      need(
        source &&
          source.kind === undefined &&
          source.agentId === agentId &&
          source.sessionKey === sessionKey &&
          source.snapshot.scopes.includes(write) &&
          Object.isFrozen(source),
      );
      restored = await restoreScheduledAutomationOperator({
        source: { kind: "gateway", snapshot: source.snapshot },
        agentId,
        context,
        requiredStartScope: write,
        assertCurrent,
      });
      assertCurrent();
      need(restored.authority.profileId === profile && restored.authority.scopes.includes(write));
      await readEntry();
      assertCurrent();
      const retained = restored;
      const control = new AbortController();
      let released = false;
      function retire() {
        if (released) {
          return;
        }
        released = true;
        if (held?.lease === lease) {
          held = undefined;
        }
        stopWatching();
        control.abort();
        retained.release();
      }
      const permissions = Object.freeze({
        flow: "control",
        run: "read",
        legacyOwnerObservation: false,
      });
      function checkSource(value) {
        try {
          need(
            !released &&
              !stopped &&
              held?.lease === lease &&
              value === source &&
              !control.signal.aborted &&
              !retained.authority.signal?.aborted,
          );
          guardPolicy(retained.authority);
          if (source.snapshot.sharedGeneration !== undefined) {
            need(shared.requiredGeneration === source.snapshot.sharedGeneration);
          }
          need(!released && held?.lease === lease);
        } catch {
          retire();
          throw new Error("Publisher enrollment unavailable or retired");
        }
      }
      const lease = Object.freeze({
        source,
        sourceCommit,
        imageDigest,
        sourceDigest,
        agentId,
        sessionKey,
        permissions,
        webhook,
        pluginId: continuationPluginId,
        controllerId: continuationController,
        signal: control.signal,
        assertCurrent: checkSource,
        assertPermitted(value, kind, access) {
          checkSource(value);
          need((kind === "run" || kind === "flow") && permissions[kind] === access);
        },
      });
      held = { lease, retire, request };
      restored = undefined;
      // The private caller only gets a completion signal, never the source.
      checkSource(source);
    } catch {
      throw new Error("Publisher enrollment unavailable or retired");
    } finally {
      answerOpen = false;
      stopWatchingRun?.();
      if (held?.request !== request) {
        stopWatching();
      }
      request.signal.removeEventListener("abort", cancel);
      cancel();
      if (pending === request) {
        pending = undefined;
      }
      restored?.release();
      verified?.release();
    }
  }
  return Object.freeze({ requestEnrollment, provider, revoke, close });
}
