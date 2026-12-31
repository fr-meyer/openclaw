import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { createChangedNodeTestShards } from "../../scripts/lib/ci-changed-node-test-plan.mts";
import {
  ciTestShardRequiresBun,
  resolveCiTestRuntimePolicy,
  resolveCiTestRuntimeSelections,
} from "../../scripts/lib/ci-test-runtime.mts";
import {
  buildVitestRunPlans,
  createVitestRunSpecs,
  findUnmatchedExplicitTestTargets,
  parseTestProjectsArgs,
  resolveChangedTestTargetPlan,
} from "../../scripts/test-projects.test-support.mts";
import {
  dependencyNodeOwner as owner,
  dependencyNodeSuites as suites,
} from "../helpers/dependency-node-suites.js";

const cwd = fileURLToPath(new URL("../../", import.meta.url));
const representative = "test/zod-container-bounds.test.mjs";
describe("Node dependency coverage", () => {
  it.each([...suites])("delegates the exact native child %s", (file) => {
    for (const boundedOwners of [false, true]) {
      const plan = resolveChangedTestTargetPlan([file], { cwd, boundedOwners });
      expect(plan.mode).toBe("targets");
      expect(plan.targets.filter((item) => item === owner)).toEqual([owner]);
      expect(plan.targets).not.toContain(file);
    }
  });
  it("schedules the real wrapper once for explicit project arguments", () => {
    const args = [...suites, owner, "./" + representative, path.resolve(cwd, representative)];
    const specs = createVitestRunSpecs(args, { cwd });
    expect(specs.map((spec) => spec.includePatterns)).toEqual([[owner]]);
    expect(findUnmatchedExplicitTestTargets(args, cwd)).toEqual([]);
    const mixed = parseTestProjectsArgs(["-t", representative, representative, owner], cwd);
    expect(mixed.targetArgs).toEqual([owner]);
    expect(mixed.nonTargetArgs).toEqual(["-t", representative]);
  });
  it("intersects changed dependency literals once without filtering out subprocesses", () => {
    const child = "test/mcp-nowistay-sdk-regression.test.mjs";
    const peer = "test/scripts/ci-scheduled-coverage.test.ts";
    const requested = [child, "./" + child, owner, path.resolve(cwd, peer)];
    for (const { changed, expected } of [
      { changed: [child, peer], expected: [owner, peer] },
      { changed: [child], expected: [owner] },
      { changed: [peer], expected: [peer] },
      { changed: ["src/commands/doctor-a2ui-widgets.test.ts"], expected: [] },
    ]) {
      const refs: string[] = [];
      const plans = buildVitestRunPlans(["--changed", "origin/main", ...requested], cwd, (ref) => {
        refs.push(ref);
        return changed;
      });
      expect(refs).toEqual(["origin/main"]);
      expect(plans.flatMap((plan) => plan.includePatterns ?? [])).toEqual(expected);
      expect(plans.flatMap((plan) => plan.forwardedArgs)).toEqual([]);
      const specs = createVitestRunSpecs(["--", "--changed=HEAD", ...requested], {
        cwd,
        changedTargetArgs: resolveChangedTestTargetPlan(changed, { cwd }).targets,
      });
      expect(specs.flatMap((spec) => spec.includePatterns ?? [])).toEqual(expected);
      expect(specs.some((spec) => spec.pnpmArgs.includes("--changed=HEAD"))).toBe(false);
    }
  });
  it("retains native options and unrelated explicit changed selection", () => {
    const peer = "test/scripts/ci-scheduled-coverage.test.ts";
    const flags = ["-t", representative, "--reporter=dot"];
    const [plan] = buildVitestRunPlans(
      ["--changed=HEAD", representative, "--", ...flags],
      cwd,
      () => [representative],
    );
    expect(plan?.includePatterns).toEqual([owner]);
    expect(plan?.forwardedArgs).toEqual(flags);
    const [ordinary] = buildVitestRunPlans(["--changed=HEAD", peer], cwd, () => {
      throw new Error("must preserve ordinary explicit selection");
    });
    expect(ordinary?.forwardedArgs).toEqual(["--changed=HEAD"]);
    expect(ordinary?.includePatterns).toEqual([peer]);
  });
  it("refuses ambiguous changed dependency intersections", () => {
    for (const args of [
      ["--changed=HEAD", representative, "test/**/*.test.ts"],
      ["--changed=HEAD", representative, "--", "extra.test.ts"],
      [representative, "--", "--changed=HEAD"],
      ["--changed=HEAD", representative, "--changed=base"],
      ["--changed=", "base", representative],
    ]) {
      expect(() => buildVitestRunPlans(args, cwd, () => [representative])).toThrow(/one --changed/);
    }
    expect(() =>
      buildVitestRunPlans(["--changed=HEAD", representative], cwd, () => ["unknown/file.txt"], {
        broad: true,
      }),
    ).toThrow(/broad changes/);
  });
  it("preserves unrelated test selection and coalesces duplicate children", () => {
    const other = "src/commands/doctor-a2ui-widgets.test.ts";
    const current = resolveChangedTestTargetPlan([other], { cwd });
    const mixed = resolveChangedTestTargetPlan([other, ...suites, representative], { cwd });
    expect(mixed.targets).toEqual(expect.arrayContaining([other, ...current.targets, owner]));
    expect(mixed.targets.filter((file) => file === owner)).toHaveLength(1);
    expect(mixed.targets.some((file) => suites.some((child) => child === file))).toBe(false);
  });
  it("keeps the declared owner on deletion and refuses to dispatch without it", () => {
    const scratch = mkdtempSync(path.join(tmpdir(), "dependency-node-"));
    try {
      for (const file of [representative, owner]) {
        expect(resolveChangedTestTargetPlan([file], { cwd: scratch }).targets).toContain(owner);
        const reasons: string[] = [];
        const shards = createChangedNodeTestShards([file], {
          cwd: scratch,
          runnerBackend: "github",
          selectedTestTargets: [],
          onFallback: (reason) => reasons.push(reason),
        });
        expect(shards).toBeNull();
        expect(reasons).toContain("missing dependency Node test owner");
      }
    } finally {
      rmSync(scratch, { recursive: true, force: true });
    }
  });
  it("schedules the executable owner for explicit native choices", () => {
    const shards = createChangedNodeTestShards([representative], {
      cwd,
      runnerBackend: "github",
      selectedTestTargets: [...suites, owner],
    });
    expect(shards).not.toBeNull();
    const names: string[] = [];
    for (const shard of shards ?? []) {
      names.push(...(shard.targets ?? []), ...(shard.includePatterns ?? []));
      for (const group of shard.groups ?? []) {
        names.push(...(group.includePatterns ?? []));
      }
    }
    expect(names).toContain(owner);
    for (const suite of suites) {
      expect(names).not.toContain(suite);
    }
  });
  it.each(["node", "bun-all", "dual-all"])("keeps the wrapper on Node under %s", (value) => {
    const policy = resolveCiTestRuntimePolicy({ OPENCLAW_CI_TEST_RUNTIME_POLICY: value });
    const [plan] = buildVitestRunPlans([owner], cwd);
    if (!plan) {
      throw new Error("Missing owner configuration");
    }
    for (const selected of [
      { targets: [owner] },
      { configs: [plan.config], includePatterns: [owner] },
    ]) {
      expect(resolveCiTestRuntimeSelections(selected, policy, cwd)).toEqual([{ runtime: "node" }]);
      expect(ciTestShardRequiresBun(selected, policy, cwd)).toBe(false);
    }
  });
});
