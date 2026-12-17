import type { WorkboardCard } from "@openclaw/workboard-contract";
import { describe, expect, it } from "vitest";
import { redactClaimToken, redactDispatchResult } from "./card-redaction.js";

function createCard(metadata?: WorkboardCard["metadata"]): WorkboardCard {
  return {
    id: "card-1",
    title: "Ship cleanup",
    status: "running",
    priority: "normal",
    labels: ["cleanup"],
    position: 1,
    createdAt: 1,
    updatedAt: 1,
    metadata,
  };
}

describe("redactClaimToken", () => {
  it("preserves card identity when there is no claim", () => {
    const card = createCard({ archivedAt: 1 });

    expect(redactClaimToken(card)).toBe(card);
  });

  it("redacts the token without mutating the card", () => {
    const card = createCard({
      claim: {
        ownerId: "worker",
        token: "secret-token",
        claimedAt: 1,
        lastHeartbeatAt: 2,
      },
    });

    const redacted = redactClaimToken(card);

    expect(redacted).not.toBe(card);
    expect(redacted.labels).toBe(card.labels);
    expect(redacted.metadata).not.toBe(card.metadata);
    expect(redacted.metadata?.claim).not.toBe(card.metadata?.claim);
    expect(redacted.metadata?.claim?.token).toBe("[redacted]");
    expect(card.metadata?.claim?.token).toBe("secret-token");
  });
});

describe("redactDispatchResult", () => {
  it("redacts all summary card groups and preserves failure metadata", () => {
    const claim = { ownerId: "fixture", token: "fixture-marker", claimedAt: 1, lastHeartbeatAt: 2 };
    const card = createCard({ claim });
    const startFailures = [{ cardId: "failed-card", error: "Fixture failure." }];
    const result = {
      promoted: [card],
      reclaimed: [card],
      blocked: [card],
      orchestrated: [card],
      count: 4,
      startFailures,
    };

    const redacted = redactDispatchResult(result);

    for (const group of ["promoted", "reclaimed", "blocked", "orchestrated"] as const) {
      expect(redacted[group]).toEqual([
        { ...card, metadata: { ...card.metadata, claim: { ...claim, token: "[redacted]" } } },
      ]);
    }
    expect(redacted.count).toBe(result.count);
    expect(redacted.startFailures).toEqual(startFailures);
    expect(card.metadata?.claim?.token).toBe("fixture-marker");
  });
});
