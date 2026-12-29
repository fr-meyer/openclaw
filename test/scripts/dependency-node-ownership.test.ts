import { copyFileSync, lstatSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { assert, describe, expect, it } from "vitest";
import { createChangedNodeTestShards } from "../../scripts/lib/ci-changed-node-test-plan.mts";
import { listNodeTestVolumeConfigFiles } from "../../scripts/lib/ci-node-test-inventory.mts";
import { resolveCiTestRuntimeInventory } from "../../scripts/lib/ci-test-runtime.mts";
import {
  buildVitestRunPlans,
  resolveChangedTestTargetPlan,
} from "../../scripts/test-projects.test-support.mts";
import {
  dependencyNodeOwner as owner,
  dependencyNodeSuites as suites,
  dependencyNodeTarget,
} from "../helpers/dependency-node-suites.js";
import { fullSuiteVitestShards } from "../vitest/vitest.test-shards.mjs";

const cwd = fileURLToPath(new URL("../../", import.meta.url));

describe("Native dependency ownership", () => {
  it("keeps the MCP and HTTP suites distinct from unrelated Node tests", () => {
    expect(new Set(suites).size).toBe(suites.length);
    expect(suites).toEqual(
      expect.arrayContaining([
        "test/mcp-nowistay-schema-compatibility.test.mjs",
        "test/mcp-nowistay-sdk-regression.test.mjs",
        "test/http-cache-semantics-compat.test.mjs",
      ]),
    );
    for (const file of [
      "test/unregistered-native.test.mjs",
      "scripts/docker/package-current-publisher.test.mjs",
      "scripts/docker/run-with-matrix-crypto-cache.test.mjs",
      "scripts/docker/runtime-plugins/mergeguez-pr-lifecycle/test/capture-integrity.test.mjs",
      "scripts/docker/runtime-plugins/mergeguez-pr-lifecycle/test/current-parity.test.mjs",
      "scripts/docker/runtime-plugins/mergeguez-pr-lifecycle/test/runtime-pin-transition.test.mjs",
    ]) {
      expect(dependencyNodeTarget(file)).toBe(file);
    }
  });

  it("registers the wrapper once and keeps its children out of direct Vitest discovery", () => {
    const plans = buildVitestRunPlans([owner], cwd);
    expect(plans).toMatchObject([{ includePatterns: [owner] }]);
    assert(plans[0]);
    const config = plans[0].config;
    const projects = fullSuiteVitestShards.flatMap((shard) => shard.projects);
    expect(projects.filter((project) => project === config)).toEqual([config]);
    // The aggregate census credits declared children even if a child disappeared.
    for (const file of [owner, ...suites]) {
      expect(lstatSync(path.join(cwd, file), { throwIfNoEntry: false })?.isFile(), file).toBe(true);
    }
    const files = listNodeTestVolumeConfigFiles(config);
    expect(files?.filter((file) => file === owner)).toEqual([owner]);
    for (const child of suites) {
      expect(files).not.toContain(child);
    }
  });

  it("selects the wrapper exactly once when its shared routing helper changes", () => {
    const plan = resolveChangedTestTargetPlan(["test/helpers/dependency-node-suites.ts"], { cwd });
    expect(plan.targets.filter((target) => target === owner)).toEqual([owner]);
    for (const suite of suites) {
      expect(plan.targets).not.toContain(suite);
    }
  });

  it.each(["node", "bun-all", "dual-all"] as const)(
    "keeps the wrapper on Node in mixed and whole-shard selections under %s",
    (policy) => {
      const peer = "test/scripts/ci-scheduled-coverage.test.ts";
      const files = [owner, peer];
      const [plan] = buildVitestRunPlans(files, cwd);
      assert(plan);
      expect(plan.includePatterns).toEqual(files);
      const config = plan.config;
      const shard = fullSuiteVitestShards.find((entry) => entry.projects.includes(config));
      assert(shard);
      for (const execution of [
        { configs: [config], includePatterns: files },
        { configs: [shard.config] },
      ]) {
        const inventory = resolveCiTestRuntimeInventory(
          config,
          files,
          undefined,
          policy,
          execution,
        );
        const runtimes = (file: string) =>
          inventory?.filter((row) => row?.files.includes(file)).map((row) => row?.runtime);
        expect(runtimes(owner)).toEqual(["node"]);
        expect(runtimes(peer)).toEqual(
          policy === "dual-all" ? ["node", "bun"] : [policy === "node" ? "node" : "bun"],
        );
      }
    },
  );

  it.each([...suites])("keeps a deleted %s on its real wrapper or refuses dispatch", (file) => {
    const root = mkdtempSync(path.join(tmpdir(), "dependency-ownership-"));
    try {
      const target = path.join(root, owner);
      mkdirSync(path.dirname(target), { recursive: true });
      copyFileSync(path.join(cwd, owner), target);
      for (const selectedTestTargets of [undefined, [], [file, owner, file]]) {
        const shards = createChangedNodeTestShards([file], {
          cwd: root,
          runnerBackend: "github",
          selectedTestTargets,
        });
        const selected = shards?.flatMap((shard) => [
          ...(shard.targets ?? []),
          ...(shard.includePatterns ?? []),
          ...(shard.groups ?? []).flatMap((group) => group.includePatterns ?? []),
        ]);
        expect(selected?.filter((item) => item === owner)).toEqual([owner]);
        expect(selected).not.toContain(file);
      }
      rmSync(target);
      for (const changed of [[file], ["test/scripts/ci-scheduled-coverage.test.ts"]]) {
        const reasons: string[] = [];
        const shards = createChangedNodeTestShards(changed, {
          cwd: root,
          runnerBackend: "github",
          selectedTestTargets: [file],
          onFallback: (reason) => reasons.push(reason),
        });
        expect(shards).toBeNull();
        expect(reasons).toContain("missing dependency Node test owner");
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
