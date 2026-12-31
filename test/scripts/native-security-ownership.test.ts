import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import {
  NATIVE_RUNNER_PROOF,
  NATIVE_SECURITY_ADAPTER,
  NATIVE_SECURITY_TEST_FILES,
  nativeSecurityAdapterForPath,
  nativeSecurityTargetsForPath,
} from "../../scripts/fork-release/native_security.mjs";
import { resolveCiTestRuntimeSelections } from "../../scripts/lib/ci-test-runtime.mts";
import {
  buildVitestRunPlans,
  resolveChangedTestTargetPlan,
} from "../../scripts/test-projects.test-support.mts";
import {
  dependencyNodeOwner,
  dependencyNodeSuites,
  dependencyNodeTarget,
} from "../helpers/dependency-node-suites.js";

const cwd = fileURLToPath(new URL("../../", import.meta.url));
const previousOwner = "test/scripts/dependency-node-suites.test.ts";

it("assigns the shared native children to one executable owner while retaining both catalogs", () => {
  expect(dependencyNodeOwner).toBe(NATIVE_SECURITY_ADAPTER);
  const fork = new Set<string>(NATIVE_SECURITY_TEST_FILES);
  const maintained = new Set<string>(dependencyNodeSuites);
  expect([...fork].filter((file) => !maintained.has(file))).toEqual([
    "test/a2ui-native-zod-regression.test.mjs",
  ]);
  expect([...maintained].filter((file) => !fork.has(file))).toEqual([
    "test/canvas-widget-input-regression.test.mjs",
    "test/http-cache-semantics-compat.test.mjs",
  ]);
  const shared = [...fork].filter((file) => maintained.has(file));
  expect(shared).toHaveLength(7);
  for (const file of shared) {
    expect(nativeSecurityAdapterForPath(file, cwd)).toBe(dependencyNodeTarget(file));
  }
  expect(dependencyNodeTarget(previousOwner)).toBe(NATIVE_SECURITY_ADAPTER);
  expect(
    buildVitestRunPlans([previousOwner, ...shared, NATIVE_SECURITY_ADAPTER], cwd),
  ).toMatchObject([{ includePatterns: [NATIVE_SECURITY_ADAPTER] }]);
});

it.each(["native_security", "native_tests"])(
  "schedules both the adapter and runner proof once when %s changes",
  (name) => {
    const changed = "scripts/fork-release/" + name + ".mjs";
    const expected = [NATIVE_SECURITY_ADAPTER, NATIVE_RUNNER_PROOF];
    expect(nativeSecurityTargetsForPath(changed, cwd)).toEqual(expected);
    const plan = resolveChangedTestTargetPlan([changed], { cwd });
    for (const target of expected) {
      expect(plan.targets.filter((item) => item === target)).toEqual([target]);
    }
    const native = new Set<string>(NATIVE_SECURITY_TEST_FILES);
    expect(plan.targets.filter((item) => native.has(item))).toEqual([]);
  },
);

it.each(["node", "bun-all", "dual-all"] as const)(
  "reserves Node for the fork subprocesses under %s",
  (policy) => {
    for (const file of [NATIVE_RUNNER_PROOF, NATIVE_SECURITY_ADAPTER]) {
      const [plan] = buildVitestRunPlans([file], cwd);
      if (!plan) {
        throw new Error(`Missing Vitest owner for ${file}`);
      }
      expect(plan.includePatterns).toEqual([file]);
      for (const selection of [
        { targets: [file] },
        { configs: [plan.config], includePatterns: [file] },
      ]) {
        expect(resolveCiTestRuntimeSelections(selection, policy, cwd)).toEqual([
          { runtime: "node" },
        ]);
      }
    }
  },
);
