import { createHash } from "node:crypto";
import type {
  WorkboardAutomation,
  WorkboardCard,
  WorkboardLaunchState,
} from "@openclaw/workboard-contract";

// Reuse would allow a cached Gateway acceptance to be mistaken for a new worker.
// Refuse additional intents at capacity. Never evict an earlier reservation.
const MAX_INTENT_RESERVATIONS = 64;
const PREFIX = "workboard:intent:";
const DIGEST = /^[0-9a-f]{64}$/;

export function intentProvisionalRunId(cardId: string, intentRunId: unknown): string {
  if (
    typeof intentRunId !== "string" ||
    intentRunId.length !== 43 ||
    !/^wb-[0-9a-f]{40}$/.test(intentRunId)
  ) {
    throw new Error("intentRunId must be a wb-<40 lowercase hex> dispatch intent id.");
  }
  return (
    PREFIX + createHash("sha256").update(cardId).update("\0").update(intentRunId).digest("hex")
  );
}

function reservation(launch?: WorkboardLaunchState): string | undefined {
  const key = launch?.provisionalRunId;
  if (typeof key !== "string" || !key.startsWith(PREFIX)) {
    return undefined;
  }
  const suffix = key.slice(PREFIX.length);
  // Earlier synthetic or imported non-digest launch labels cannot match a real key.
  return suffix.length === 64 && DIGEST.test(suffix) ? suffix : undefined;
}

// Only previously persisted state and the store's owned launch transition may
// change this list. Never derive it from a public automation patch or an attempt.
export function dispatchIntentReservations(
  previous?: WorkboardAutomation,
  next?: WorkboardLaunchState,
): string[] | undefined {
  const stored = previous?.reservedIntentDigests;
  if (
    stored !== undefined &&
    (!Array.isArray(stored) ||
      stored.length > MAX_INTENT_RESERVATIONS ||
      stored.some((item) => typeof item !== "string" || item.length !== 64 || !DIGEST.test(item)))
  ) {
    throw new Error("Invalid Workboard dispatch intent history. Reconcile the card first.");
  }
  const held = new Set(stored);
  const last = previous?.launch;
  const prior = reservation(last);
  if (prior && !(last?.phase === "failed" && last.intentDeclined === true)) {
    held.add(prior);
  }
  const digest = reservation(next);
  if (digest) {
    if (
      next?.phase === "failed" &&
      next.intentDeclined === true &&
      last?.phase === "prepared" &&
      prior === digest &&
      last.preparedAt === next.preparedAt &&
      last.claimGeneration === next.claimGeneration
    ) {
      held.delete(digest);
    } else {
      held.add(digest);
    }
  }
  if (held.size > MAX_INTENT_RESERVATIONS) {
    throw new Error("Workboard dispatch intent history is full. Reconcile the card first.");
  }
  return held.size ? [...held] : undefined;
}

export function assertDispatchIntentAvailable(card: WorkboardCard, key: string): void {
  const held = dispatchIntentReservations(card.metadata?.automation);
  if (held?.includes(key.slice(PREFIX.length))) {
    throw new Error(
      "This Workboard dispatch intent is already reserved. Inspect the current session, run, and claim before retrying.",
    );
  }
  if (held && held.length >= MAX_INTENT_RESERVATIONS) {
    throw new Error("Workboard dispatch intent history is full. Reconcile the card first.");
  }
}
