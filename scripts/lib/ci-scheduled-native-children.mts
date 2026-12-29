import { lstatSync } from "node:fs";
import { join } from "node:path";
import {
  dependencyNodeOwner,
  dependencyNodeSuites,
} from "../../test/helpers/dependency-node-suites.ts";
import {
  mergeguezPublisherCatalog,
  mergeguezPublisherOwner,
  mergeguezPublisherSuites,
} from "../../test/helpers/mergeguez-publisher-suites.ts";
import {
  NATIVE_SECURITY_ADAPTER,
  NATIVE_SECURITY_TEST_FILES,
  listNativeSecurityTests,
} from "../fork-release/native_security.mjs";

/** Mirror the scheduled native wrappers without running their child suites. */
export function listScheduledNativeChildren(
  selected: ReadonlySet<string>,
  tracked: readonly string[],
  sourceRoot: string,
): string[] {
  const maintained = new Set<string>(dependencyNodeSuites);
  const children = new Set<string>();
  let fork: ReadonlySet<string> | undefined;
  for (const file of tracked) {
    if (maintained.has(file)) {
      if (selected.has(dependencyNodeOwner)) {
        children.add(file);
      }
    } else if (selected.has(NATIVE_SECURITY_ADAPTER) && NATIVE_SECURITY_TEST_FILES.includes(file)) {
      // Historical trees omit the fork child. A tracked but missing child must fail discovery.
      fork ??= new Set<string>(listNativeSecurityTests(sourceRoot));
      if (fork.has(file)) {
        children.add(file);
      }
    }
  }
  if (selected.has(mergeguezPublisherOwner)) {
    for (const file of [
      mergeguezPublisherCatalog,
      mergeguezPublisherOwner,
      ...mergeguezPublisherSuites,
    ]) {
      // The tracked test inventory omits helpers. The wrapper still needs its actual catalog.
      if (
        (file !== mergeguezPublisherCatalog && !tracked.includes(file)) ||
        !lstatSync(join(sourceRoot, file), { throwIfNoEntry: false })?.isFile()
      ) {
        throw new Error(`Missing scheduled Mergeguez publisher input: ${file}`);
      }
    }
    for (const file of mergeguezPublisherSuites) {
      children.add(file);
    }
  }
  return [...children];
}
