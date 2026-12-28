import { expect, it, vi } from "vitest";
import { makeStoredZip } from "./actions-artifact-zip.test-support.js";

const transport = vi.hoisted(() => ({ read: vi.fn() }));
vi.mock("node:child_process", async (importOriginal) => ({
  ...(await importOriginal<typeof import("node:child_process")>()),
  execFileSync: (...args: unknown[]) => transport.read(...args),
}));

import { verifyStablePublishRecovery } from "../../scripts/lib/stable-publish-recovery.mjs";

it("rejects a completed split-recovery step without its runner input header", async () => {
  const repository = "openclaw/openclaw";
  const npmRunId = "101";
  const npmAttempt = 2;
  const sourceSha = "a".repeat(40);
  const toolingSha = "b".repeat(40);
  const run = {
    id: Number(npmRunId),
    run_attempt: npmAttempt,
    head_sha: toolingSha,
    path: ".github/workflows/openclaw-npm-release.yml",
    event: "workflow_dispatch",
    status: "completed",
    conclusion: "success",
    repository: { full_name: repository },
    head_repository: { full_name: repository },
  };
  const job = {
    name: "publish_openclaw_npm",
    run_id: run.id,
    run_attempt: run.run_attempt,
    head_sha: run.head_sha,
    status: "completed",
    conclusion: "success",
    steps: [{ name: "Publish", number: 4, status: "completed", conclusion: "success" }],
  };
  const endpoint = `repos/${repository}/actions/runs/${npmRunId}`;
  const attempt = `${endpoint}/attempts/${npmAttempt}`;
  const responses = new Map<string, string | Buffer>([
    [endpoint, JSON.stringify(run)],
    [attempt, JSON.stringify(run)],
    [`${attempt}/jobs?per_page=100&page=1`, JSON.stringify({ total_count: 1, jobs: [job] })],
    [
      `${attempt}/logs`,
      makeStoredZip({ "publish_openclaw_npm/4_Publish.txt": "fixture output\n" }),
    ],
  ]);
  transport.read.mockImplementation((command: string, [method, path]: [string, string]) => {
    const response = command === "gh" && method === "api" ? responses.get(path) : undefined;
    if (response === undefined) {
      throw new Error(`Unexpected recovery transport request: ${command} ${method} ${path}`);
    }
    return response;
  });

  await expect(
    verifyStablePublishRecovery({
      evidence: {
        releaseTag: "v2026.9.6",
        releaseVersion: "2026.9.6",
        releaseSha: sourceSha,
        releasePublishRunId: "100",
        operatorRecovery: { npmPublishRunId: npmRunId, dockerPromotionRunId: "102" },
        workflowRuns: [{ label: "OpenClaw NPM Release", id: npmRunId }],
      },
      manifest: { targetSha: sourceSha },
      sourceSha,
      tag: "v2026.9.6",
    }),
  ).rejects.toThrow("Publish runner input group missing.");
  expect(transport.read).toHaveBeenCalledTimes(responses.size);
});
