import { describe, expect, it } from "vitest";
import { matchesSessionCompletionOwner } from "./session-completion-owner.js";

describe("session completion attribution", () => {
  const child = { runId: "run-1", swarmRunId: "swarm-1" };
  it("allows older rows without a last run once child authority has been verified", () => {
    expect(matchesSessionCompletionOwner({}, child)).toBe(true);
  });
  it("excludes a replacement run even for a collector", () => {
    expect(matchesSessionCompletionOwner({ lastRunId: "run-2" }, { ...child, collect: true })).toBe(
      false,
    );
    expect(matchesSessionCompletionOwner({ lastRunId: "run-1" }, child)).toBe(true);
  });
  it("accepts a swarm completion only on the matching collector", () => {
    const session = { lastRunId: "swarm-1" };
    expect(matchesSessionCompletionOwner(session, child)).toBe(false);
    expect(matchesSessionCompletionOwner(session, { ...child, collect: true })).toBe(true);
    expect(
      matchesSessionCompletionOwner(session, { ...child, collect: true, swarmRunId: "swarm-2" }),
    ).toBe(false);
  });
});
