export const mergeguezPublisherOwner = "test/scripts/mergeguez-publisher.test.ts";
export const mergeguezPublisherCatalog = "test/helpers/mergeguez-publisher-suites.ts";
const mergeguezPublisherSuites = [
  "scripts/docker/package-current-publisher.test.mjs",
  "scripts/docker/runtime-plugins/mergeguez-pr-lifecycle/test/capture-integrity.test.mjs",
  "scripts/docker/runtime-plugins/mergeguez-pr-lifecycle/test/current-parity.test.mjs",
  "scripts/docker/runtime-plugins/mergeguez-pr-lifecycle/test/runtime-pin-transition.test.mjs",
] as const;

export const matrixCacheSuite = "scripts/docker/run-with-matrix-crypto-cache.test.mjs";
export const dockerPackageSuites = [...mergeguezPublisherSuites, matrixCacheSuite] as const;
