import type {
  WorkboardCard,
  WorkboardClaim,
  WorkboardLaunchState,
} from "@openclaw/workboard-contract";
import { isFutureDateTimestampMs } from "openclaw/plugin-sdk/number-runtime";
import { asPositiveSafeInteger } from "openclaw/plugin-sdk/string-coerce-runtime";
import { cardBoardId, cardRunId, cardSessionKey } from "./store-card-helpers.js";
import { DEFAULT_WORKBOARD_DISPATCH_OWNER } from "./store-constants.js";
import { hasValidLaunchClaim } from "./store-normalizers.js";

export function claimMatchesLaunch(
  claim: WorkboardClaim | undefined,
  launch: WorkboardLaunchState | undefined,
): boolean {
  if (!claim || !launch || !hasValidLaunchClaim(launch)) {
    return false;
  }
  if (launch.claimGeneration !== undefined) {
    return claim.ownerId === launch.claimOwnerId && claim.claimedAt === launch.claimGeneration;
  }
  // Preserve launches written before the claim snapshot was introduced.
  return claim.claimedAt <= launch.preparedAt;
}

export function claimConflictsWithLaunch(
  claim: WorkboardClaim | undefined,
  launch: WorkboardLaunchState | undefined,
): boolean {
  if (!launch) {
    return false;
  }
  if (!claim) {
    return (
      !hasValidLaunchClaim(launch) ||
      (launch.phase === "prepared" && launch.claimGeneration !== undefined)
    );
  }
  return !claimMatchesLaunch(claim, launch);
}

export function isExactDispatchLaunch(launch: WorkboardLaunchState): boolean {
  return (
    Object.hasOwn(launch, "preparedBoardId") ||
    Object.hasOwn(launch, "preparedRevision") ||
    Object.hasOwn(launch, "heartbeatRevision")
  );
}

export function pendingDispatchIsCurrent(card: WorkboardCard): boolean {
  const launch = card.metadata?.automation?.launch;
  const exactClaim = card.metadata?.claim;
  if (exactClaim?.exactDispatch && !claimMatchesLaunch(exactClaim, launch)) {
    return false;
  }
  if (launch?.phase !== "prepared" || !isExactDispatchLaunch(launch)) {
    return true;
  }
  const claim = card.metadata?.claim;
  return Boolean(
    card.status === "running" &&
    !card.metadata?.archivedAt &&
    launch.preparedBoardId &&
    launch.preparedBoardId === cardBoardId(card) &&
    asPositiveSafeInteger(launch.preparedRevision) !== undefined &&
    (launch.heartbeatRevision ?? launch.preparedRevision) === card.updatedAt &&
    launch.claimGeneration !== undefined &&
    claimMatchesLaunch(claim, launch) &&
    isFutureDateTimestampMs(claim?.expiresAt),
  );
}

function sanitizeSessionSegment(value: string | undefined, fallback: string): string {
  const sanitized = (value ?? fallback)
    .trim()
    .replace(/[^a-zA-Z0-9_-]/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "");
  return (sanitized || fallback).slice(0, 96);
}

export function workboardSessionKeyForCard(card: WorkboardCard): string {
  const boardId = sanitizeSessionSegment(cardBoardId(card), "default");
  const cardId = sanitizeSessionSegment(card.id, "card");
  const suffix = `subagent:workboard-${boardId}-${cardId}`;
  return card.agentId ? `agent:${sanitizeSessionSegment(card.agentId, "agent")}:${suffix}` : suffix;
}

function sessionKeyMatchesCard(candidate: string, cardKey: string): boolean {
  return (
    candidate === cardKey ||
    (cardKey.startsWith("subagent:workboard-") && candidate.endsWith(`:${cardKey}`))
  );
}

export function workboardCardMatchesLifecycleLink(
  card: WorkboardCard,
  source: { sessionKey?: string; runId?: string },
): boolean {
  if (
    !pendingDispatchIsCurrent(card) ||
    claimConflictsWithLaunch(card.metadata?.claim, card.metadata?.automation?.launch)
  ) {
    return false;
  }
  const linkedSessionKey = cardSessionKey(card);
  const sessionMatches = Boolean(
    source.sessionKey &&
    (linkedSessionKey
      ? sessionKeyMatchesCard(source.sessionKey, linkedSessionKey)
      : sessionKeyMatchesCard(source.sessionKey, workboardSessionKeyForCard(card))),
  );
  const linkedRunId = cardRunId(card);
  const launch = card.metadata?.automation?.launch;
  if (launch && isExactDispatchLaunch(launch)) {
    // A card reuses its session across launches. The bounded attempt log cannot
    // establish which worker finished, even when it contains no conflicting ID.
    const runId =
      launch.phase === "accepted"
        ? (launch.acceptedRunId ?? launch.provisionalRunId)
        : launch.provisionalRunId;
    return (
      launch.phase !== "failed" &&
      sessionMatches &&
      Boolean(runId) &&
      linkedRunId === runId &&
      source.runId === runId
    );
  }
  if (linkedRunId && source.runId) {
    if (source.runId !== linkedRunId) {
      const sourceBelongsToPriorAttempt = card.metadata?.attempts?.some(
        (attempt) => attempt.runId === source.runId && attempt.runId !== linkedRunId,
      );
      const mayBackfillProvisionalRun =
        !sourceBelongsToPriorAttempt &&
        launch?.provisionalRunId === linkedRunId &&
        (launch.phase === "prepared" ||
          (launch.phase === "accepted" && launch.acceptedRunId === undefined));
      if (!mayBackfillProvisionalRun) {
        return false;
      }
    }
    return linkedSessionKey && source.sessionKey ? sessionMatches : true;
  }
  return sessionMatches;
}

export function workboardCardSessionLookupKey(card: WorkboardCard): string {
  const linked = cardSessionKey(card);
  if (linked) {
    return linked;
  }
  const key = workboardSessionKeyForCard(card);
  // The dispatcher claim is not a session owner before acceptance records a link.
  return card.agentId === DEFAULT_WORKBOARD_DISPATCH_OWNER &&
    card.metadata?.claim?.ownerId === DEFAULT_WORKBOARD_DISPATCH_OWNER
    ? key.slice(key.indexOf("subagent:workboard-"))
    : key;
}
