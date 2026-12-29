import { it } from "vitest";
import { accepts, rejects } from "./schema.test-support.js";
import { UpdateRecoveryCleanupParamsSchema } from "./update-runs.js";

it("allows a confirmed selection only on explicit cleanup for the expected owner", () => {
  const owner = { expectedOwnerId: "owner" };
  const runId = "27d967ef-0485-4f98-a93a-229d50c75111";
  const expectedSelection = "ab".repeat(32);
  const bound = { ...owner, dryRun: false, expectedSelection };
  accepts(
    UpdateRecoveryCleanupParamsSchema,
    bound,
    owner,
    { ...owner, dryRun: true },
    { ...owner, dryRun: false },
    { ...owner, runId },
  );
  rejects(
    UpdateRecoveryCleanupParamsSchema,
    { dryRun: false, expectedSelection },
    { ...owner, expectedSelection },
    { ...bound, dryRun: true },
    { ...bound, runId },
    { ...owner, runId, expectedSelection },
    { ...bound, expectedSelection: expectedSelection.slice(1) },
    { ...bound, expectedSelection: expectedSelection + "0" },
    { ...bound, expectedSelection: "z".repeat(64) },
    { ...bound, expectedSelection: null },
  );
});
