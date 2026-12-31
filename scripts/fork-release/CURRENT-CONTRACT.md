# Current tooling integration contract

> **Native fork image smoke held:** static layout inspection, origin capture and
> verification of existing receipts stay available. New `seal`, `seal-gcp` and
> `qualify-retained-*` operations refuse before native execution or producing a
> qualification receipt. They cannot be used to claim an image is qualified.
> This hold does not change the canonical Docker workflow or enable custom CI.

Repository: `fr-meyer/openclaw`, ID `1309456040` only.
This integration is **source preparation, not completed CI, review, release or
production qualification**. No historic fork workflow/action/reviewer is enabled.

## Current PR/release assessment

`pr.py` keeps intent, owner, same-repository head/base, exact refs, seal,
source-tree/binary-diff/inventory, check run/attempt/job, current-head
approval, outstanding-change-request and transitive merged-dependency gates.
The release controller still consumes `assess_live`; there is no bypass or
replacement for private-operation assessment.

For the PR's **actual `main` base**, assessment accepts only the existing native
upstream `.github/workflows/ci.yml` named `CI`, its exact run/attempt/check URL,
current PR/head/base association, and current head or current synthetic merge
commit. Supply the complete job inventory for one attempt. Each job must
belong to that run, attempt, branch and commit. Every job must have completed
without failure or cancellation. The unique `preflight`, `security-fast` and
`openclaw/ci-gate` jobs must succeed. Bind the check ID to the last of these
and require its successful lane and workflow revision checks. Partial reruns
without all three jobs do not qualify. For offline main assessment, pass
`--jobs` a JSON object containing the API's `total_count` and the combined
`jobs` array from every page of the same attempt. A bare array has no count.
The CI job and the Security Review commit status are separate records even
when their names match. This does not accept any arbitrary green
workflow or relabel historical image-producer attestations. This API currently
accepts the native `pull_request` route, not arbitrary manual/scheduled runs.

**The fork does not use Pullfrog.** Assessment never requests its check, review,
comments or thread data. The compatibility fields report that the app is
inapplicable. They do not indicate a successful review.

A human reviewer other than the author may approve the current head through
a formal GitHub approval. The fork also recognizes its sole maintainer's
explicit decision on a ready PR authored and owned by `fr-meyer`. This policy
pins the owner account (ID `26621962`) and both repository identities. Revisit
the policy if maintenance responsibility changes.

After reviewing the diff, submit a GitHub pull request review using **Comment**
with this single line as the review body. Replace the placeholders, using
full 40-character commit IDs for both revisions.

```text
OpenClaw approve #<number> head=<head-sha> base=<target>@<base-sha>
```

Use `withdraw` in place of `approve` to block that revision until a new
explicit sign-off. The last matching owner decision wins. A different head,
base commit or target needs a fresh decision. The review must also belong to
this PR and commit. Ordinary conversation, issue comments, pending reviews,
app verdicts and authorship alone cannot sign off. A formal change request
still blocks both paths until resolved or dismissed.

Assessment records `approvalSource` and the owner review ID when applicable.
Live assessment reads the owner decision again before returning. This
is a fork policy decision. It does not create a GitHub approval, alter branch
protection, authorize a merge, spend a budget or approve deployment.

For **non-main** targets the native main PR workflow is inapplicable. Ownership,
intent, current-head approval and dependency checks remain. An actual
target change is refused before review reads.

`assess_live` reads the fork's REST endpoints using the supplied reader or the
existing operator token. Live job reads use pages of 25 with at most three
concurrent requests, a 1,000-job cap and the same 45-second assessment deadline. No reviewer
is requested and neither assessment command authorizes a merge. The broker
retains final mutation authority.

## Exact-base opening preflight

`opening-preflight --checkout BASE --base-sha SHA [--target main]` checks exact
HEAD and the real accepted native CI, Security Review and ClawSweeper workflow
bytes against `native-ci-contract.json`. These are supported upstream admission
source pins, **not new GitHub CI checks or merge gates**. Unknown source drift
fails closed pending ordinary source reconciliation. Current health security/
runtime corrections do not change these pins.

The old fork-only literal draft guard is not in current upstream. This helper
does not falsely promise that draft status suppresses upstream ClawSweeper
activity. It reports that distinction explicitly, invokes no provider and does
not edit upstream admission, install a replacement guard or revive retired
Mergeguez/Codex review. Opening/publishing PRs still uses the approved owner's
scope and the broker's external-effects controls. Preflight is not authorization
for external dispatch or proof of remote workflow enabled/disabled state.

## Historical callers versus current product tests

Real old workflow/action/dispatcher/assessment source is archived ONLY under
`test-data/historical-v105/`, with inert `.txt` names and exact original
commit/path/blob/size/SHA256 pins. `historical_sources.py` verifies those bytes.
No file is installed under `.github` and no old callable action is introduced.
Historical caller assertions are explicitly labeled historical. All original
assertions are retained; old synthetic assessment tests run only against the
pinned original historical owner and provide no current review or CI evidence.
Current runtime, seal, version-selection, source-ancestry and exact supported
preflight assertions continue to use actual candidate modules/source. There
are no skips, xfails, FileNotFound fallbacks or claimed passing historical CI.

No tests were executed in this source-only repair. Existing historical test
scaffolding is preserved, not produced or presented as acceptance evidence.

## Native-security source join present, qualification pending (R6)

Both actual authorized adapters (`test/scripts/native-security.test.ts` and
`test/scripts/native-runner.test.ts`) and all six actual mandatory suites are
present: Zod bounds, A2UI, Discord, body-parser, MSAL and Undici. Existing native
planner, changed-file owner, Node-runtime Vitest shard and aggregate-ownership
hooks remain joined. These are actual product sources, not generic substitutes.
The original strict body-parser suite is activated byte-for-byte, with no changed
assertions, fixtures, skips or dependency-identity expectations.

The parent separately completed genuine stock pnpm12.4.2 lock-only generation
for the scoped `body-parser@2.4.0>qs:6.16.1` selector. Global and Express-own
`qs@6.16.0` remain unchanged. That scoped generation preserved all unrelated
application packages, snapshots, importers and the package-manager document.
With that generated graph composed,
the former scoped-qs source/dependency incompatibility is resolved. This source
activation neither regenerates nor changes dependencies or version policy.

Source inventory is now **six of six mandatory suites plus both real adapters,
present but UNQUALIFIED**. The existing availability logic dynamically reports
`source_present_unqualified` and `qualified: false` when all required actual
sources exist; it is unchanged, not forced to pass. Missing required files still
fail closed. Mapping/ownership/source presence cannot establish installed
behavior, security acceptance or successful CI. Genuine exact-head native
upstream CI, actual mandatory-suite execution and supported integration proof
remain pending. No tests were executed in this source-only activation.

The R2 real-source availability assertions remain in the actual native-runner
Vitest owner. Existing component scaffolding is not proof of security/provider
execution. The unchanged R3 `test-data/pending-security-join/` archive and its
PINS record the original strict bytes and the former state as historical
provenance, not a current missing-source or dependency-block status. Optional
legacy Nowistay ownership still depends on the real feature/source being present;
no removed legacy product is revived. The owner subsequently approved the exact
`tar@8.0.2` release-age exception, expiring after 2026-12-05T06:01:26.107Z.
The separately reviewed 29-file consumer migration and genuine stock pnpm12.4.2
three-file manifest/workspace/lock delta are now composed. All retained unrelated
package and snapshot blocks, including ws, cross-spawn and both qs selections,
remain unchanged. This is source/dependency selection, not security or runtime
qualification; native CI remains required.

## Unchanged programme obligations

Current #22 path obligations are now reconciled individually: real-DKIM and
crabline coverage, staged-package root safety and its actual regression case,
and native ownership integration are implemented; provider socket-read and
workspace diagnostic normalization were already present and preserved.
Current manifest/lock already represent the follow-redirects, mailauth Joi and
crabline RE2 repair selections, and the exact newer accepted ws health graph
is preserved. The scoped body-parser qs source contract is now aligned with
the parent-generated graph; actual native-CI qualification remains pending.
The parent's accepted npm-lock generator repair and its existing test source
are preserved; the genuine pinned formatter repair is also composed. No
synthetic fixture is substituted for native CI.

The selected v2026.10.9 preparation target is unchanged and not promoted.
All six unique held #37 retained-OCI deltas remain absent, #37 no-main,
#42 no-merge and #1 staging-only remain. R6 preserves the latest accepted health,
memory and npm-generator source, the unchanged strict body-parser suite and
the genuine generated qs graph. It adds only the separately reviewed tar
consumer migration and stock-generated dependency delta under the exact
owner-approved tar exception. No older whole candidate is transplanted over
newer source. No other age exemption, merge, runtime activation or deployment
is authorized by this composition.
Native upstream CI and broker-only final mutation authority remain in effect.
No release/programme/functionality qualification is claimed from source syntax.
