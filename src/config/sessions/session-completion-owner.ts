/**
 * Evaluate a completion in the same session-store read that returned its timing.
 * Callers still have to verify the child authority. Legacy records without a
 * recorded last run carry no competing owner. A collector can also finish on
 * behalf of its own swarm. An ordinary child cannot claim that completion.
 */
export function matchesSessionCompletionOwner(
  session: { lastRunId?: string },
  child: { runId: string; collect?: boolean; swarmRunId?: string },
): boolean {
  return (
    !session.lastRunId ||
    session.lastRunId === child.runId ||
    (child.collect === true && session.lastRunId === child.swarmRunId)
  );
}
