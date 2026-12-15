import assert from "node:assert/strict";
import { test } from "vitest";
import { createAutoscrubCommit } from "../../scripts/github/dependency-guard.mjs";
import { findMaintainerApproval } from "../../scripts/github/guard-review.mjs";

const head = "a".repeat(40);
const base = "b".repeat(40);
const bots = [
  { type: "Bot", id: 285669409, login: "mergeguez[bot]" },
  { type: "Bot", id: 325213916, login: "le-commis[bot]" },
] as const;

type Actor = { type: string; id: number; login: string };
type FixtureOptions = {
  owner?: string;
  repo?: string;
  repoId?: number;
  role?: string;
  error?: Error & { status: number };
};

function fixture(user: Actor, opts: FixtureOptions = {}) {
  const pullRequest = {
    number: 1,
    state: "open",
    user,
    head: { sha: head, ref: "synthetic" },
    base: { sha: base, ref: "main", repo: { id: opts.repoId ?? 1309456040 } },
  };
  const reads = { permission: 0, comments: 0 };
  const guard = {
    owner: opts.owner ?? "fr-meyer",
    repo: opts.repo ?? "openclaw",
    pullPath: "/synthetic/pulls/1",
    pullRequest,
    api: {
      async request(path: string) {
        if (path === "/synthetic/pulls/1") return structuredClone(pullRequest);
        assert.match(path, /\/collaborators\/[^/]+\/permission$/);
        reads.permission++;
        if (opts.error) throw opts.error;
        return { role_name: opts.role };
      },
      async paginate() {
        reads.comments++;
        return [];
      },
    },
  };
  return { guard, reads };
}

test("trusted bot authors use the existing author path; trust is conjunctive", async () => {
  for (const bot of bots) {
    const admitted = fixture(bot);
    assert.deepEqual(await findMaintainerApproval(admitted.guard), {
      kind: "author",
      login: bot.login,
      role: "maintain",
      sha: head,
    });
    assert.deepEqual(admitted.reads, { permission: 0, comments: 0 });
    for (const denied of [
      fixture(bot, { owner: "another-owner" }),
      fixture(bot, { repo: "another-repo" }),
      fixture(bot, { repoId: 1 }),
      fixture({ ...bot, id: 1 }),
      fixture({ ...bot, login: "other[bot]" }),
      fixture({ ...bot, id: bot === bots[0] ? bots[1].id : bots[0].id }),
      fixture({ ...bot, type: "Other" }),
    ]) {
      assert.equal(await findMaintainerApproval(denied.guard), null);
      assert.deepEqual(denied.reads, { permission: 0, comments: 1 });
    }
    const userTyped = fixture({ ...bot, type: "User" }, { role: "write" });
    assert.equal(await findMaintainerApproval(userTyped.guard), null);
    assert.equal(userTyped.reads.permission, 1);
  }
});

test("human author authority still comes from the live repository role", async () => {
  const user = { type: "User", id: 10, login: "synthetic-human" };
  for (const role of ["maintain", "admin", "write", "triage", "read", undefined]) {
    const { guard, reads } = fixture(user, role === undefined ? {} : { role });
    const result = await findMaintainerApproval(guard);
    assert.equal(result?.role, role === "maintain" || role === "admin" ? role : undefined);
    assert.equal(reads.permission, 1);
  }
  const denied = fixture(user, { error: Object.assign(new Error("missing"), { status: 404 }) });
  assert.equal(await findMaintainerApproval(denied.guard), null);
  const error = Object.assign(new Error("unavailable"), { status: 503 });
  await assert.rejects(
    findMaintainerApproval(fixture(user, { error }).guard),
    (err) => err === error,
  );
});

test("recognized bot authors preserve the existing no-autoscrub behavior", async () => {
  for (const bot of bots) {
    const { guard, reads } = fixture(bot);
    let writes = 0;
    const result = await createAutoscrubCommit(
      {
        guard,
        baseApi: {
          async request(path: string) {
            if (path.includes("/compare/")) {
              return { base_commit: { sha: base }, merge_base_commit: { sha: base } };
            }
            assert.match(path, /\/contents\/pnpm-lock\.yaml\?ref=/);
            return { encoding: "base64", content: "c3ludGhldGlj" };
          },
        },
        writeApi: {
          async graphql() {
            writes++;
            assert.fail("Recognized author must not trigger an autoscrub write");
          },
        },
      },
      {
        owner: guard.owner,
        repo: guard.repo,
        pullRequest: guard.pullRequest,
        lockfileChanges: ["pnpm-lock.yaml"],
        targetRepository: { owner: guard.owner, repo: guard.repo },
      },
    );
    assert.equal(result, null);
    assert.equal(writes, 0);
    assert.deepEqual(reads, { permission: 0, comments: 0 });
  }
});
