// The package builder and its three plugin suites run under the same Node owner.
export const mergeguezPublisherOwner = "test/scripts/mergeguez-publisher.test.ts";
export const mergeguezPublisherCatalog = "test/helpers/mergeguez-publisher-suites.ts";
export const mergeguezPublisherSuites = [
  "scripts/docker/package-current-publisher.test.mjs",
  "scripts/docker/runtime-plugins/mergeguez-pr-lifecycle/test/capture-integrity.test.mjs",
  "scripts/docker/runtime-plugins/mergeguez-pr-lifecycle/test/current-parity.test.mjs",
  "scripts/docker/runtime-plugins/mergeguez-pr-lifecycle/test/runtime-pin-transition.test.mjs",
] as const;
