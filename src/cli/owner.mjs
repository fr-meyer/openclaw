/**
 * Private 12.12 owner handoff. No entry point, transport, authorization issuer or state writer.
 * The deployment process owns image admission, the supplied owner and its live grant.
 */
import { realpathSync } from "node:fs";
import { isAbsolute, join } from "node:path";
const id = "mergeguez-pr-lifecycle";
const sourceDigest = "811aee4cc6b189a73e4d453e395d538453e8a89ac6f53c52c01d457679f704e7";
const runtimeSha = "a14051c7000ecfc4320bdae503d4d9f7d87aa93af99c9013767a952e09e3d907";
function requireCurrent(value) {
  if (!value) {
    throw new Error("12.12 publisher deployment unavailable");
  }
}
export function bindPublisher1212({ imageRoot, release, owner, assertCurrent }) {
  // The caller authenticated an immutable, independently measured release.
  // The owner still has to agree independently and supply the live grant.
  requireCurrent(release && Object.isFrozen(release) && release.imageRoot === imageRoot);
  const sourceCommit = release.sourceCommit;
  requireCurrent(typeof sourceCommit === "string" && /^[0-9a-f]{40}$/.test(sourceCommit));
  requireCurrent(typeof owner === "function" && typeof assertCurrent === "function");
  requireCurrent(
    typeof imageRoot === "string" && isAbsolute(imageRoot) && realpathSync(imageRoot) === imageRoot,
  );
  const packageDir = join(imageRoot, "app/runtime-plugins", id);
  const runtime = join(packageDir, "src/runtime.mjs");
  const current = () => requireCurrent(assertCurrent() === undefined);
  current();
  return function publisherOwner(config) {
    const entry = config?.plugins?.entries?.[id];
    const policy = entry?.config;
    const session = policy?.ownerSessionKey;
    function verify() {
      current();
      requireCurrent(
        config?.plugins?.entries?.[id] === entry &&
          entry?.enabled === true &&
          entry.config === policy &&
          policy?.enabled === true &&
          typeof session === "string" &&
          session.trim() &&
          policy.ownerSessionKey === session &&
          policy.expectedRuntimePath === runtime &&
          policy.expectedRuntimeSha256 === runtimeSha,
      );
    }
    verify();
    const selected = owner(config);
    const method = selected?.authorizeScope === undefined ? "authorize" : "authorizeScope";
    const authorize = selected?.[method];
    const reportFailure = selected?.reportFailure;
    function checkOwner() {
      verify();
      requireCurrent(
        selected?.imageRoot === imageRoot &&
          selected.sourceCommit === sourceCommit &&
          selected.sourceDigest === sourceDigest &&
          typeof authorize === "function" &&
          selected[method] === authorize &&
          selected[method === "authorize" ? "authorizeScope" : "authorize"] === undefined &&
          typeof reportFailure === "function" &&
          selected.reportFailure === reportFailure,
      );
    }
    checkOwner();
    return Object.freeze({
      imageRoot,
      sourceCommit,
      sourceDigest,
      assertCurrent: checkOwner,
      reportFailure(error) {
        return reportFailure.call(selected, error);
      },
      [method](record) {
        checkOwner();
        requireCurrent(
          record?.id === id &&
            record.origin === "config" &&
            record.enabled === true &&
            record.status === "loaded" &&
            record.packageName === "@fr-meyer/openclaw-mergeguez-pr-lifecycle" &&
            record.packageVersion === "0.1.1" &&
            record.rootDir === packageDir &&
            record.source === join(packageDir, "index.mjs"),
        );
        checkOwner();
        const grant = authorize.call(selected, record);
        checkOwner();
        if (grant === undefined) {
          return undefined;
        }
        requireCurrent(
          grant?.config === config &&
            typeof grant.assertCurrent === "function" &&
            (method === "authorize"
              ? typeof grant.context?.admission?.assertCurrent === "function"
              : !("context" in grant)) &&
            typeof grant.owner === "function" &&
            typeof grant.bindSessionAuthority === "function",
        );
        // Native validation retains the exact original grant and observes all future mutations.
        // The grant issuer owns assertCurrent on every subsequent lifecycle and operation boundary.
        return grant;
      },
    });
  };
}
