import assert from "node:assert/strict";
import { copyFile, mkdir, rm } from "node:fs/promises";
import { dirname, matchesGlob, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { createEveryFileTestMatrix } from "../../scripts/ci-scheduled-test-plan.mts";
import {
  NATIVE_RUNNER_PROOF,
  nativeSecurityIntegrationStatus,
} from "../../scripts/fork-release/native_security.mjs";
import { decodeNodeTestGroups } from "../../scripts/lib/ci-node-test-groups-codec.mts";
import { SCHEDULED_COVERAGE_EXCEPTIONS } from "../../scripts/lib/ci-node-test-inventory.mts";
import {
  listScheduledTestFiles,
  listUnscheduledTestFiles,
} from "../../scripts/lib/ci-scheduled-coverage.mts";
import { listScheduledNativeChildren } from "../../scripts/lib/ci-scheduled-native-children.mts";
import { spawnNodeEvalSync } from "../../src/test-utils/node-process.js";
import { listGitTrackedFiles } from "../../src/test-utils/repo-files.js";
import { withTempDir } from "../../src/test-utils/temp-dir.js";
import { dependencyNodeOwner, dependencyNodeSuites } from "../helpers/dependency-node-suites.js";
import {
  mergeguezPublisherCatalog,
  mergeguezPublisherOwner,
  dockerPackageSuites,
} from "../helpers/mergeguez-publisher-suites.js";

function listTrackedTests(): string[] {
  const files = listGitTrackedFiles({ pathspecs: "." });
  assert.ok(files !== null, "Scheduled coverage requires the Git-tracked inventory");
  return files.filter((file) => /\.test\.(?:tsx?|mts|mjs|cjs|py)$/u.test(file));
}

function isExcepted(file: string): boolean {
  return SCHEDULED_COVERAGE_EXCEPTIONS.some(({ pattern }) => matchesGlob(file, pattern));
}

describe("scheduled test coverage", () => {
  const a2ui = "test/a2ui-native-zod-regression.test.mjs";

  it("delegates the fork-only child and shared children once to the scheduled native wrapper", () => {
    const scheduled = listScheduledTestFiles();
    const native = [...dependencyNodeSuites, a2ui];
    expect(scheduled).toContain(dependencyNodeOwner);
    expect(scheduled.filter((file) => native.includes(file)).toSorted()).toEqual(native.toSorted());
    expect(listUnscheduledTestFiles()).not.toContain(a2ui);
    const tracked = [...native, a2ui, dependencyNodeSuites[0], "test/unowned.test.mjs"];
    expect(listScheduledNativeChildren(new Set(), tracked, process.cwd())).toEqual([]);
    expect(
      listScheduledNativeChildren(new Set([dependencyNodeOwner]), tracked, process.cwd()),
    ).toEqual(native);
  });

  it("refuses coverage for a tracked but missing fork child without changing historical ownership", async () => {
    await withTempDir("scheduled-native-coverage-", async (root) => {
      await mkdir(resolve(root, "test/scripts"), { recursive: true });
      const historical = [dependencyNodeOwner, NATIVE_RUNNER_PROOF, ...dependencyNodeSuites];
      for (const file of historical) {
        await copyFile(resolve(file), resolve(root, file));
      }
      const selected = new Set([dependencyNodeOwner]);
      expect(nativeSecurityIntegrationStatus(root)).toMatchObject({
        interfaceComplete: false,
        qualified: false,
        missing: [a2ui],
      });
      expect(listScheduledNativeChildren(selected, historical, root)).toEqual(dependencyNodeSuites);
      expect(() => listScheduledNativeChildren(selected, [...historical, a2ui], root)).toThrow(
        /integration incomplete.*a2ui-native-zod-regression/,
      );
    });
  });

  it("delegates the Matrix and four Mergeguez suites once to the selected tooling owner", () => {
    const native = new Set<string>(dockerPackageSuites);
    expect(native.size).toBe(5);
    expect(native.has("scripts/docker/run-with-matrix-crypto-cache.test.mjs")).toBe(true);
    const scheduled = listScheduledTestFiles();
    expect(scheduled).toContain(mergeguezPublisherOwner);
    expect(scheduled.filter((file) => native.has(file)).toSorted()).toEqual(
      dockerPackageSuites.toSorted(),
    );
    expect(listUnscheduledTestFiles().filter((file) => native.has(file))).toEqual([]);
    const tracked = [mergeguezPublisherOwner, ...dockerPackageSuites, ...dockerPackageSuites];
    expect(
      listScheduledNativeChildren(new Set([dependencyNodeOwner]), tracked, process.cwd()),
    ).toEqual([]);
    expect(
      listScheduledNativeChildren(new Set([mergeguezPublisherOwner]), tracked, process.cwd()),
    ).toEqual(dockerPackageSuites);
  });

  it("refuses Docker package coverage when the catalog, owner or a native child is missing", async () => {
    await withTempDir("scheduled-publisher-coverage-", async (root) => {
      const tracked = [mergeguezPublisherOwner, ...dockerPackageSuites];
      const selected = new Set([mergeguezPublisherOwner]);
      for (const file of [mergeguezPublisherCatalog, ...tracked]) {
        await mkdir(dirname(resolve(root, file)), { recursive: true });
        await copyFile(resolve(file), resolve(root, file));
      }
      expect(listScheduledNativeChildren(selected, tracked, root)).toEqual(dockerPackageSuites);
      for (const missing of [mergeguezPublisherCatalog, ...tracked]) {
        await rm(resolve(root, missing));
        expect(() => listScheduledNativeChildren(selected, tracked, root)).toThrow(missing);
        await copyFile(resolve(missing), resolve(root, missing));
      }
      for (const missing of tracked) {
        expect(() =>
          listScheduledNativeChildren(
            selected,
            tracked.filter((file) => file !== missing),
            root,
          ),
        ).toThrow(missing);
      }
    });
  });

  it("preserves the tracked test inventory with literal Git pathspecs", () => {
    const result = spawnNodeEvalSync(
      'import { scheduledTrackedTestFiles } from "./scripts/lib/ci-node-test-inventory.mts"; console.log(JSON.stringify(scheduledTrackedTestFiles()));',
      {
        env: { ...process.env, GIT_LITERAL_PATHSPECS: "1" },
        maxBuffer: 16 * 1024 * 1024,
      },
    );
    expect(result.status, result.stderr).toBe(0);
    expect(JSON.parse(result.stdout)).toEqual(listTrackedTests());
  });

  it("accounts for every tracked test without leaking covered or excepted files into the daily lane", () => {
    const tracked = listTrackedTests();
    expect(tracked.length).toBeGreaterThan(0);
    const trackedSet = new Set(tracked);
    const scheduled = new Set(listScheduledTestFiles());
    const everyFile = listUnscheduledTestFiles();
    const everyFileSet = new Set(everyFile);

    expect(
      tracked.filter(
        (file) => !scheduled.has(file) && !everyFileSet.has(file) && !isExcepted(file),
      ),
    ).toEqual([]);
    expect(
      everyFile.filter((file) => !trackedSet.has(file) || scheduled.has(file) || isExcepted(file)),
    ).toEqual([]);

    for (const exception of SCHEDULED_COVERAGE_EXCEPTIONS) {
      expect(exception.owner.trim(), exception.pattern).not.toBe("");
      expect(exception.reason.trim(), exception.pattern).not.toBe("");
      expect(
        tracked.some((file) => matchesGlob(file, exception.pattern)),
        `Stale scheduled coverage exception: ${exception.pattern}`,
      ).toBe(true);
    }
  });

  it("packs every unscheduled file exactly once as an explicit runner include", () => {
    const actual: string[] = [];
    for (const row of createEveryFileTestMatrix().include) {
      const groups = decodeNodeTestGroups(row.groups_gzip_base64);
      expect(groups.length).toBeGreaterThan(0);
      for (const group of groups) {
        assert.ok(typeof group === "object" && group !== null && "includePatterns" in group);
        const patterns = group.includePatterns;
        assert.ok(Array.isArray(patterns), "Daily groups must use explicit file includes");
        expect(patterns.length).toBeGreaterThan(0);
        for (const file of patterns) {
          assert.equal(typeof file, "string");
          actual.push(file);
        }
      }
    }

    expect(actual.toSorted()).toEqual(listUnscheduledTestFiles().toSorted());
    expect(new Set(actual).size).toBe(actual.length);
  });

  it("keeps live and non-Vitest tests out of the secretless every-file lane", () => {
    const restricted = listTrackedTests().filter(
      (file) => !/\.test\.(?:tsx?|mts)$/u.test(file) || /\.live\.test\./u.test(file),
    );
    const scheduled = new Set(listScheduledTestFiles());
    const everyFile = new Set(listUnscheduledTestFiles());

    expect(restricted.filter((file) => everyFile.has(file))).toEqual([]);
    expect(restricted.filter((file) => !scheduled.has(file) && !isExcepted(file))).toEqual([]);
  });
});
