import copy
import json
from pathlib import Path
from historical_sources import historical_text, historical_pr_module
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import release
import preflight

import pr


def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], check=True,
                          capture_output=True, text=True).stdout.strip()


def fixture(root, historical=False):
    git(root, "init", "-q")
    git(root, "config", "user.email", "release-test@example.invalid")
    git(root, "config", "user.name", "Release Test")
    (root / "src").mkdir()
    (root / "src/a.test.ts").write_text("test('a', () => {});\n")
    (root / "src/b.test.ts").write_text("test('b', () => {});\n")
    (root / "product.txt").write_text("before\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "base")
    base = git(root, "rev-parse", "HEAD")
    base_tree = git(root, "rev-parse", "HEAD^{tree}")
    origin = base
    if historical:
        (root / "product.txt").write_text("prior downstream behavior\n")
        git(root, "add", "product.txt")
        git(root, "commit", "-qm", "prior downstream patch")
        origin = git(root, "rev-parse", "HEAD")
        git(root, "checkout", "-q", "-b", "admitted", base)
    (root / "product.txt").write_text("after\n")
    git(root, "add", "product.txt")
    git(root, "commit", "-qm", "product")
    source = git(root, "rev-parse", "HEAD")
    source_tree = git(root, "rev-parse", "HEAD^{tree}")
    changed_digest = pr.sha256(subprocess.run(
        ["git", "-C", str(root), "diff", "--binary", "--full-index", "--no-ext-diff", base, source],
        check=True, capture_output=True).stdout)
    manifest = {
        "schema": "openclaw.fork-release.v1", "repository": "fr-meyer/openclaw",
        "candidate": "test-release", "productionEligible": True,
        "source": {"baseCommit": base, "baseTree": base_tree,
                   "patches": [{"commit": source, "tree": source_tree}],
                   "commit": source, "tree": source_tree},
        "gates": {"patchLifecycle": ["src/a.test.ts"],
                  "producerConsumer": ["src/b.test.ts"]},
        "image": {"architecture": "amd64", "extensions": "codex"},
        "review": {"prNumber": 7, "baseSha": base,
                   "changedDiffSha256": changed_digest},
    }
    manifest_path = root / "scripts/fork-release/manifest.json"
    manifest_path.parent.mkdir(parents=True)
    manifest_path.write_text(json.dumps(manifest) + "\n")
    inventory = {
        "schema": "openclaw.fork-patch-inventory.v1", "repository": manifest["repository"],
        "candidate": manifest["candidate"], "manifestSha256": pr.sha256(manifest_path.read_bytes()),
        "upstream": {"tag": "v2026.10.1", "tagObject": "1" * 40, "commit": base,
                     "verificationSha256": "a" * 64},
        "patches": [{"id": "fixture-product", "originCommit": origin if historical else source, "disposition": "adapt" if historical else "carry",
                     "appliedCommit": source, "rationale": "Keep the fixture change", "evidenceSha256": None,
                     "regressionTests": ["src/a.test.ts"], "dependsOn": [], "regressionOwner": "fixture",
                     "paths": [{"path": "product.txt", "boundary": "container", "sourceCommit": origin if historical else source,
                                "sourceTree": git(root, "rev-parse", origin + "^{tree}") if historical else source_tree,
                                "sourceBlob": git(root, "rev-parse", (origin if historical else source) + ":product.txt"),
                                "upstreamBlob": git(root, "rev-parse", base + ":product.txt"),
                                "candidateBlob": git(root, "rev-parse", source + ":product.txt")}]}]}
    manifest_path.with_name("patch-inventory.json").write_text(json.dumps(inventory) + "\n")
    git(root, "add", "scripts/fork-release/manifest.json", "scripts/fork-release/patch-inventory.json")
    git(root, "commit", "-qm", "manifest seal")
    head = git(root, "rev-parse", "HEAD")
    body = pr.template("release", "fr-meyer", "main", "Test release candidate", [])
    event = {
        "action": "synchronize", "repository": {"full_name": "fr-meyer/openclaw"},
        "pull_request": {"number": 7, "draft": True, "body": body,
                         "user": {"login": "fr-meyer"},
                         "head": {"sha": head, "ref": "candidate/test-release",
                                  "repo": {"full_name": "fr-meyer/openclaw"}},
                         "base": {"sha": base, "ref": "main",
                                  "repo": {"full_name": "fr-meyer/openclaw"}}},
    }
    run = {"runId": 91, "attempt": 1, "checkRunId": 101,
           "workflowSha": "d" * 40}
    return manifest_path, event, run


class PrTests(unittest.TestCase):
    def setUp(self):
        original = release.git
        def observed_tag(checkout, *args):
            # Tag creation is forbidden in this task. Only the tag observation is
            # synthetic; source ancestry, blobs, diff and seal commits use real Git.
            if args[:2] == ("cat-file", "tag") and args[2] == "1" * 40:
                manifest = json.loads((Path(checkout) / "scripts/fork-release/manifest.json").read_text())
                return "object " + manifest["source"]["baseCommit"] + "\ntype commit\ntag v2026.10.1\n\nfixture"
            return original(checkout, *args)
        self.tag_patch = patch.object(release, "git", side_effect=observed_tag)
        self.tag_patch.start()
        self.addCleanup(self.tag_patch.stop)

    def test_historical_caller_checkout_still_admits_current_offline_seal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "origin"
            root.mkdir()
            manifest_path, event, _ = fixture(root)
            checkout = Path(directory) / "metadata"
            workflow = historical_text('workflow')
            metadata_step = workflow.split("- name: Checkout exact candidate metadata", 1)[1].split(
                "- name:", 1)[0]
            depth = re.search(r"fetch-depth:\s*(\d+)", metadata_step)
            self.assertIsNotNone(depth)
            manual = workflow.split("  qualify-and-prepare:", 1)[1]
            self.assertIn("candidate_head_sha:", workflow)
            self.assertIn("github.ref == 'refs/heads/main'", manual)
            self.assertIn("--manifest metadata/scripts/fork-release/manifest.json", manual)
            self.assertIn("metadata/scripts/fork-release/patch-inventory.json source", manual)
            self.assertNotIn("tooling/scripts/fork-release/manifest.json", manual)
            subprocess.run(["git", "clone", "--quiet", f"--depth={depth.group(1)}", root.as_uri(),
                            str(checkout)], check=True, capture_output=True)
            git(checkout, "fetch", "--no-tags", "--depth=1", "origin",
                event["pull_request"]["base"]["sha"])
            checked = pr.offline_release_seal(
                checkout / "scripts/fork-release/manifest.json", checkout)
            self.assertEqual(checked["sourceSha"],
                             json.loads(manifest_path.read_text())["source"]["commit"])


    def test_divergent_historical_patch_requires_explicit_pinned_object_acquisition(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "origin"
            root.mkdir()
            manifest_path, _, _ = fixture(root, historical=True)
            checkout = Path(directory) / "candidate"
            subprocess.run(["git", "clone", "--quiet", "--single-branch", "--depth=3",
                            root.as_uri(), str(checkout)], check=True, capture_output=True)
            manifest, manifest_hash = release.manifest_at(manifest_path)
            inventory_path = manifest_path.with_name("patch-inventory.json")
            inventory = json.loads(inventory_path.read_text())
            origin = inventory["patches"][0]["originCommit"]
            self.assertEqual(preflight.history_commits(inventory), [origin])
            with self.assertRaisesRegex(release.Refusal, "source_object"):
                preflight.inventory_at(inventory_path, manifest, manifest_hash, checkout, check_head=False)
            # Local file transport models the workflow's fixed-fork SHA fetch; no network/tag creation.
            git(checkout, "fetch", "--no-tags", "--depth=1", "origin", origin)
            admitted, _ = preflight.inventory_at(inventory_path, manifest, manifest_hash, checkout, check_head=False)
            self.assertEqual(admitted["patches"][0]["disposition"], "adapt")

    def test_current_opening_preflight_uses_exact_supported_base_and_security_gate(self):
        # Actual candidate Git/source only. No invented passing workflow or security gate.
        root = Path(__file__).resolve().parents[2]
        base = git(root, "rev-parse", "HEAD")
        checked = pr.opening_preflight(root, base)
        self.assertEqual(checked["baseSha"], base)
        self.assertEqual(checked["nativeCI"], ".github/workflows/ci.yml")
        self.assertEqual(checked["securityReview"], "retained")
        self.assertFalse(checked["pullfrogRequired"])
        self.assertFalse(checked["externalReviewInvoked"])
        self.assertEqual(checked["draftDispatchSuppression"],
                         "not_asserted_by_upstream_contract")
        with self.assertRaisesRegex(pr.Refusal, "differs from declared PR base"):
            pr.opening_preflight(root, "0" * 40)
        policy = json.loads(Path(pr.__file__).with_name("native-ci-contract.json").read_text())
        workflows = {name: (root / name).read_bytes() for name in policy["workflows"]}
        del workflows[".github/workflows/security-review.yml"]
        with self.assertRaisesRegex(pr.Refusal, "lacks base workflows"):
            pr.native_workflow_contract(workflows)
        non_main = pr.opening_preflight(root, base, "dev")
        self.assertFalse(non_main["pullfrogRequired"])
        self.assertFalse(non_main["nativePRCIRequired"])
        self.assertEqual(non_main["pullfrogInvocation"],
                         "none, this preflight is read-only")

    def test_historical_fork_draft_guard_preserved_as_inert_evidence(self):
        workflow = historical_text('dispatcher')
        self.assertIn("pull_request_target:", workflow)
        self.assertIn("ready_for_review", workflow)
        self.assertRegex(workflow, re.compile(
            r"github\.repository != 'fr-meyer/openclaw'\s*\|\|\s*"
            r"github\.event_name != 'pull_request_target'\s*\|\|\s*"
            r"github\.event\.pull_request\.draft == false"
        ))

    def test_draft_release_pr_binds_exact_head_base_and_diff(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest_path, event, run = fixture(root)
            evidence = pr.release_seal(pr.intake(event, run), manifest_path, root)
            self.assertTrue(evidence["draft"])
            self.assertEqual(evidence["headSha"], git(root, "rev-parse", "HEAD"))
            self.assertEqual(evidence["sourceSha"], git(root, "rev-parse", "HEAD^"))
            self.assertEqual(pr.offline_release_seal(manifest_path, root)["changedDiffSha256"],
                             evidence["changedDiffSha256"])
            self.assertEqual(pr.validate_binding(manifest_path, root)["sourceSha"],
                             evidence["sourceSha"])


    def test_seal_refuses_dirty_inventory_untracked_metadata_and_extra_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest_path, event, run = fixture(root)
            inventory_path = manifest_path.with_name("patch-inventory.json")
            inventory = json.loads(inventory_path.read_text())
            inventory["patches"][0]["rationale"] = "Dirty decision"
            inventory_path.write_text(json.dumps(inventory) + "\n")
            with self.assertRaisesRegex(pr.Refusal, "committed PR head"):
                pr.release_seal(pr.intake(event, run), manifest_path, root)
            git(root, "add", str(inventory_path))
            (root / "extra.txt").write_text("Unreviewed tooling\n")
            git(root, "add", "extra.txt")
            git(root, "commit", "--amend", "-qm", "extra seal content")
            event["pull_request"]["head"]["sha"] = git(root, "rev-parse", "HEAD")
            with self.assertRaisesRegex(pr.Refusal, "exactly manifest and inventory"):
                pr.release_seal(pr.intake(event, run), manifest_path, root)


    def test_inventory_origin_must_be_a_retained_commit_not_a_blob(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest_path, _, _ = fixture(root)
            path = manifest_path.with_name("patch-inventory.json")
            inventory = json.loads(path.read_text())
            inventory["patches"][0]["originCommit"] = inventory["patches"][0]["paths"][0]["sourceBlob"]
            path.write_text(json.dumps(inventory) + "\n")
            manifest, manifest_hash = release.manifest_at(manifest_path)
            with self.assertRaisesRegex(release.Refusal, "inventory.origin.0.commit"):
                preflight.inventory_at(path, manifest, manifest_hash, root, check_head=False)

    def test_seal_refuses_inventory_queue_and_blob_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest_path, event, run = fixture(root)
            path = manifest_path.with_name("patch-inventory.json")
            inventory = json.loads(path.read_text())
            inventory["patches"][0]["appliedCommit"] = "f" * 40
            inventory["patches"][0]["paths"][0]["candidateBlob"] = "f" * 40
            path.write_text(json.dumps(inventory) + "\n")
            with self.assertRaises(pr.Refusal) as error:
                pr.release_seal(pr.intake(event, run), manifest_path, root)
            self.assertIn("inventory.ordered_queue", str(error.exception))
            self.assertIn("inventory.path.0.candidateBlob", str(error.exception))

    def test_generated_binding_rejects_stale_hash_and_cross_candidate_rebinding(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest_path, event, _ = fixture(root)
            base = event["pull_request"]["base"]["sha"]
            source = git(root, "rev-parse", "HEAD^")
            proposal_source = root / "binding-source.json"
            proposal_source.write_text(manifest_path.read_text())
            branch = git(root, "branch", "--show-current")
            git(root, "checkout", "-q", source)
            generated = pr.generate_binding(proposal_source, root, "test-release", 7, base)
            self.assertEqual(generated["source"]["commit"], source)
            self.assertEqual(generated["review"]["changedDiffSha256"],
                             json.loads(proposal_source.read_text())["review"]["changedDiffSha256"])
            with self.assertRaisesRegex(pr.Refusal, "candidate identity"):
                pr.generate_binding(proposal_source, root, "another-candidate", 7, base)
            with self.assertRaisesRegex(pr.Refusal, "cannot be silently changed"):
                pr.generate_binding(proposal_source, root, "test-release", 8, base)
            git(root, "checkout", "-q", branch)
            changed = json.loads(manifest_path.read_text())
            changed["review"]["changedDiffSha256"] = "0" * 64
            manifest_path.write_text(json.dumps(changed) + "\n")
            with self.assertRaisesRegex(pr.Refusal, "changed diff binding is stale"):
                pr.validate_binding(manifest_path, root)
            changed["review"]["changedDiffSha256"] = generated["review"]["changedDiffSha256"]
            changed["source"]["baseTree"] = "0" * 40
            manifest_path.write_text(json.dumps(changed) + "\n")
            with self.assertRaisesRegex(pr.Refusal, "source binding is stale"):
                pr.validate_binding(manifest_path, root)

    def test_metadata_reseal_reuses_product_diff_but_rechecks_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest_path, event, run = fixture(root)
            before = pr.release_seal(pr.intake(event, run), manifest_path, root)
            manifest = json.loads(manifest_path.read_text())
            manifest["candidate"] = "test-release-resealed"
            manifest_path.write_text(json.dumps(manifest) + "\n")
            inventory_path = manifest_path.with_name("patch-inventory.json")
            inventory = json.loads(inventory_path.read_text())
            inventory["candidate"] = manifest["candidate"]
            inventory["manifestSha256"] = pr.sha256(manifest_path.read_bytes())
            inventory_path.write_text(json.dumps(inventory) + "\n")
            git(root, "add", "scripts/fork-release/manifest.json", "scripts/fork-release/patch-inventory.json")
            git(root, "commit", "--amend", "-qm", "manifest seal")
            event["pull_request"]["head"]["sha"] = git(root, "rev-parse", "HEAD")
            after = pr.release_seal(pr.intake(event, run), manifest_path, root)
            self.assertNotEqual(before["headSha"], after["headSha"])
            self.assertTrue(pr.reusable_changed_diff(before, after))
            self.assertNotEqual(before["inventorySha256"], after["inventorySha256"])
            event["pull_request"]["base"]["sha"] = "f" * 40
            with self.assertRaisesRegex(pr.Refusal, "manifest PR/base"):
                pr.release_seal(pr.intake(event, run), manifest_path, root)

    def test_historical_exact_review_and_check_expire_when_head_moves(self):
        # Unchanged original synthetic component contract, never native-CI/Pullfrog proof.
        pr = historical_pr_module()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest_path, event, run_context = fixture(root)
            evidence = pr.release_seal(pr.intake(event, run_context), manifest_path, root)
            current = {
                "number": 7, "state": "open", "body": event["pull_request"]["body"],
                "user": {"login": "fr-meyer"},
                "head": {"sha": evidence["headSha"], "ref": "candidate/test-release",
                         "repo": {"full_name": "fr-meyer/openclaw"}},
                "base": {"sha": evidence["baseSha"], "ref": "main",
                         "repo": {"full_name": "fr-meyer/openclaw"}},
            }
            reviews = [{"id": 1, "submitted_at": "2026-10-09T00:00:00Z",
                        "user": {"login": "reviewer"}, "state": "APPROVED",
                        "commit_id": evidence["headSha"]}]
            run = {"id": 91, "run_attempt": 1, "event": "pull_request",
                   "conclusion": "success", "head_branch": "candidate/test-release",
                   "head_sha": evidence["headSha"],
                   "pull_requests": [{"number": 7, "head": {"sha": evidence["headSha"]},
                                      "base": {"sha": evidence["baseSha"]}}],
                   "repository": {"full_name": "fr-meyer/openclaw"},
                   "path": pr.WORKFLOW}
            jobs = [{"check_run_url": "https://api.github.com/repos/fr-meyer/openclaw/check-runs/101",
                     "conclusion": "success"}]
            self.assertEqual(pr.assess_current(evidence, current, reviews, run, jobs)["reviewState"],
                             "approved_exact_head")
            prefix = "repos/fr-meyer/openclaw"
            snapshots = {
                f"{prefix}/pulls/7": current,
                f"{prefix}/actions/runs/91": run,
                f"{prefix}/pulls/7/reviews?per_page=100&page=1": reviews,
                f"{prefix}/actions/runs/91/attempts/1/jobs?per_page=100&page=1": {"jobs": jobs},
            }
            self.assertFalse(pr.assess_live(evidence, snapshots.__getitem__)["mergeAuthorized"])
            changed_body = copy.deepcopy(current)
            changed_body["body"] = pr.template("release", "fr-meyer", "main",
                                               "Test release candidate",
                                               ["12:" + "a" * 40])
            with self.assertRaisesRegex(pr.Refusal, "PR intent changed"):
                pr.assess_current(evidence, changed_body, reviews, run, jobs)
            snapshots[f"{prefix}/pulls/7"] = changed_body
            with self.assertRaisesRegex(pr.Refusal, "PR intent changed"):
                pr.assess_live(evidence, snapshots.__getitem__)
            snapshots[f"{prefix}/pulls/7"] = current
            dependent = copy.deepcopy(evidence)
            dependent["dependsOn"] = [{"number": 12, "headSha": "a" * 40}]
            dependent_current = copy.deepcopy(current)
            dependent_current["body"] = changed_body["body"]
            snapshots[f"{prefix}/pulls/7"] = dependent_current
            snapshots[f"{prefix}/pulls/12"] = {
                "number": 12, "head": {"sha": "a" * 40},
                "base": {"ref": "main", "repo": {"full_name": "fr-meyer/openclaw"}},
                "state": "open", "merged_at": None,
            }
            with self.assertRaisesRegex(pr.Refusal, "dependency is not merged"):
                pr.assess_live(dependent, snapshots.__getitem__)
            snapshots[f"{prefix}/pulls/7"] = current
            moved = copy.deepcopy(current)
            moved["head"]["sha"] = "e" * 40
            with self.assertRaisesRegex(pr.Refusal, "head/base advanced"):
                pr.assess_current(evidence, moved, reviews, run, jobs)
            moved = copy.deepcopy(current)
            moved["base"]["sha"] = "e" * 40
            with self.assertRaisesRegex(pr.Refusal, "head/base advanced"):
                pr.assess_current(evidence, moved, reviews, run, jobs)
            failed_jobs = copy.deepcopy(jobs)
            failed_jobs[0]["conclusion"] = "failure"
            with self.assertRaisesRegex(pr.Refusal, "exact PR check"):
                pr.assess_current(evidence, current, reviews, run, failed_jobs)
            reviews.append({"id": 2, "submitted_at": "2026-10-09T00:01:00Z",
                            "user": {"login": "reviewer"}, "state": "CHANGES_REQUESTED",
                            "commit_id": evidence["headSha"]})
            with self.assertRaisesRegex(pr.Refusal, "change request"):
                pr.assess_current(evidence, current, reviews, run, jobs)

    def test_historical_run_is_bound_to_current_pr_and_commit(self):
        # Unchanged original synthetic component contract, never native-CI/Pullfrog proof.
        pr = historical_pr_module()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest_path, event, run_context = fixture(root)
            evidence = pr.release_seal(pr.intake(event, run_context), manifest_path, root)
            current = {**copy.deepcopy(event["pull_request"]), "state": "open",
                       "merge_commit_sha": "f" * 40}
            reviews = [{"id": 1, "user": {"login": "reviewer"}, "state": "APPROVED",
                        "commit_id": evidence["headSha"]}]
            run = {"id": 91, "run_attempt": 1, "event": "pull_request",
                   "conclusion": "success", "head_branch": evidence["headRef"],
                   "head_sha": evidence["headSha"],
                   "pull_requests": [{"number": 7, "head": {"sha": evidence["headSha"]},
                                      "base": {"sha": evidence["baseSha"]}}],
                   "repository": {"full_name": evidence["repository"]}, "path": pr.WORKFLOW}
            jobs = [{"check_run_url": "https://api.github.com/repos/fr-meyer/openclaw/check-runs/101",
                     "conclusion": "success"}]
            for commit in (evidence["headSha"], current["merge_commit_sha"]):
                with self.subTest(accepted_commit=commit):
                    checked = {**run, "head_sha": commit}
                    self.assertEqual(pr.assess_current(evidence, current, reviews, checked, jobs)["headSha"],
                                     evidence["headSha"])

            invalid = {}
            invalid["stale_commit_same_branch"] = {**run, "head_sha": "e" * 40}
            invalid["missing_commit"] = {key: value for key, value in run.items() if key != "head_sha"}
            invalid["missing_pr_association"] = {key: value for key, value in run.items()
                                                 if key != "pull_requests"}
            invalid["empty_pr_association"] = {**run, "pull_requests": []}
            invalid["wrong_pr"] = copy.deepcopy(run)
            invalid["wrong_pr"]["pull_requests"][0]["number"] = 8
            invalid["stale_pr_head"] = copy.deepcopy(run)
            invalid["stale_pr_head"]["pull_requests"][0]["head"]["sha"] = "e" * 40
            invalid["stale_pr_base"] = copy.deepcopy(run)
            invalid["stale_pr_base"]["pull_requests"][0]["base"]["sha"] = "e" * 40
            invalid["duplicate_pr_association"] = {**run, "pull_requests": run["pull_requests"] * 2}
            invalid["malformed_pr_head"] = copy.deepcopy(run)
            invalid["malformed_pr_head"]["pull_requests"][0]["head"] = None
            for reason, changed in invalid.items():
                with self.subTest(rejected=reason), self.assertRaisesRegex(pr.Refusal, "check run"):
                    pr.assess_current(evidence, current, reviews, changed, jobs)

    def test_task_intent_requires_owner_and_declared_dependency(self):
        body = pr.template("task", "fr-meyer", "main", "Isolated work", ["12:" + "a" * 40])
        event = {"action": "opened", "repository": {"full_name": "fr-meyer/openclaw"},
                 "pull_request": {"number": 13, "draft": True, "body": body,
                                  "user": {"login": "fr-meyer"},
                                  "head": {"sha": "b" * 40, "ref": "task/isolate-work",
                                           "repo": {"full_name": "fr-meyer/openclaw"}},
                                  "base": {"sha": "c" * 40, "ref": "main",
                                           "repo": {"full_name": "fr-meyer/openclaw"}}}}
        evidence = pr.intake(event, {"runId": 1, "attempt": 1, "checkRunId": 2,
                                     "workflowSha": "d" * 40})
        self.assertTrue(evidence["draft"])
        self.assertEqual(evidence["dependsOn"][0]["number"], 12)
        event["pull_request"]["head"]["repo"]["full_name"] = "other/fork"
        with self.assertRaisesRegex(pr.Refusal, "external PR head"):
            pr.intake(event, evidence["run"])
        event["pull_request"]["head"]["repo"]["full_name"] = "fr-meyer/openclaw"
        event["pull_request"]["base"]["ref"] = "other"
        with self.assertRaisesRegex(pr.Refusal, "target differs"):
            pr.intake(event, evidence["run"])
        event["pull_request"]["base"]["ref"] = "main"
        event["pull_request"]["user"]["login"] = "unknown"
        with self.assertRaisesRegex(pr.Refusal, "declared owner"):
            pr.intake(event, evidence["run"])
        event["pull_request"]["body"] = body.replace('"owner": "fr-meyer"', '"owner": "<script>"')
        with self.assertRaisesRegex(pr.Refusal, "PR body needs one"):
            pr.intake(event, evidence["run"])
        event["pull_request"]["user"]["login"] = "fr-meyer"
        event["pull_request"]["body"] = body.replace('"headSha": "' + "a" * 40 + '"', '"headSha": "bad"')
        with self.assertRaisesRegex(pr.Refusal, "invalid dependency identity"):
            pr.intake(event, evidence["run"])
        event["pull_request"]["body"] = body
        event["pull_request"]["number"] = 12
        with self.assertRaisesRegex(pr.Refusal, "depends on itself"):
            pr.intake(event, evidence["run"])

    def test_transitive_dependency_cycle_is_refused(self):
        evidence = {"schema": "openclaw.fork-task-pr-evidence.v1", "repository": "fr-meyer/openclaw",
                    "prNumber": 1, "kind": "task", "owner": "fr-meyer", "target": "dev",
                    "scope": "one",
                    "headRef": "task/a", "headSha": "a" * 40, "baseSha": "b" * 40,
                    "dependsOn": [{"number": 2, "headSha": "c" * 40}],
                    "run": {"runId": 9, "attempt": 1, "checkRunId": 10}}
        prefix = "repos/fr-meyer/openclaw"
        def current(number, head, body, state="closed", merged="2026-10-09T00:00:00Z"):
            return {"number": number, "state": state, "merged_at": merged, "body": body,
                    "user": {"login": "fr-meyer"},
                    "head": {"sha": head, "ref": "task/a", "repo": {"full_name": "fr-meyer/openclaw"}},
                    "base": {"sha": "b" * 40, "ref": "dev", "repo": {"full_name": "fr-meyer/openclaw"}}}
        snapshots = {
            f"{prefix}/pulls/1": current(1, "a" * 40,
                                           pr.template("task", "fr-meyer", "dev", "one",
                                                       ["2:" + "c" * 40]), "open", None),
            f"{prefix}/pulls/2": current(2, "c" * 40, pr.template("task", "fr-meyer", "dev", "two", ["3:" + "d" * 40])),
            f"{prefix}/pulls/3": current(3, "d" * 40, pr.template("task", "fr-meyer", "dev", "three", ["1:" + "a" * 40])),
            f"{prefix}/actions/runs/9": {"id": 9, "run_attempt": 1, "event": "pull_request",
                                              "conclusion": "success", "head_branch": "task/a",
                                              "head_sha": "a" * 40,
                                              "pull_requests": [{"number": 1, "head": {"sha": "a" * 40},
                                                                 "base": {"sha": "b" * 40}}],
                                              "repository": {"full_name": "fr-meyer/openclaw"}, "path": pr.WORKFLOW},
            f"{prefix}/pulls/1/reviews?per_page=100&page=1": [
                {"id": 1, "user": {"login": "reviewer", "type": "User"}, "state": "APPROVED", "commit_id": "a" * 40}],
            f"{prefix}/actions/runs/9/attempts/1/jobs?per_page=100&page=1": {"jobs": [
                {"check_run_url": f"https://api.github.com/{prefix}/check-runs/10", "conclusion": "success"}]},
        }
        with self.assertRaisesRegex(pr.Refusal, "dependency cycle"):
            pr.assess_live(evidence, snapshots.__getitem__)


class ForkMainReviewTests(unittest.TestCase):
    def setUp(self):
        repo = {"full_name": "fr-meyer/openclaw", "id": pr.REPOSITORY_ID}
        head, base = "a" * 40, "b" * 40
        self.current = {
            "number": 7, "state": "open", "draft": False,
            "body": pr.template("task", "fr-meyer", "main", "review contract", []),
            "user": {"login": "fr-meyer"},
            "head": {"sha": head, "ref": "task/review", "repo": dict(repo)},
            "base": {"sha": base, "ref": "main", "repo": dict(repo)},
        }
        self.evidence = pr.intake(
            {"repository": repo, "action": "opened", "pull_request": self.current},
            {"runId": 9, "attempt": 1, "checkRunId": 11, "workflowSha": head},
        )
        self.reviews = [{"id": 21, "user": {"login": "reviewer", "type": "User"},
                         "state": "APPROVED", "commit_id": head}]
        self.run = {
            "id": 9, "run_attempt": 1, "event": "pull_request", "conclusion": "success",
            "status": "completed", "name": "CI", "workflow_id": 12, "path": pr.WORKFLOW,
            "repository": repo, "head_repository": dict(repo),
            "head_branch": "task/review", "head_sha": head,
            "pull_requests": [{"number": 7, "head": copy.deepcopy(self.current["head"]),
                               "base": copy.deepcopy(self.current["base"])}],
        }
        self.jobs = [
            {"id": i, "name": name, "run_id": 9, "run_attempt": 1, "workflow_name": "CI",
             "head_sha": head, "head_branch": "task/review", "status": "completed",
             "check_run_url": f"https://api.github.com/repos/fr-meyer/openclaw/check-runs/{i}",
             "conclusion": "success"}
            for i, name in enumerate(("openclaw/ci-gate", "preflight", "security-fast"), 11)
        ]
        self.jobs[0]["steps"] = [
            {"name": name, "conclusion": "success", "status": "completed"}
            for name in ("Verify selected CI lanes", "Confirm validated workflow revision")
        ]

    def assess(self):
        return pr.assess_current(self.evidence, self.current, self.reviews, self.run, self.jobs)

    def owner_review(self, action="approve", review_id=33):
        account = {"login": "fr-meyer", "id": 26621962, "type": "User"}
        self.current["user"] = dict(account)
        for side in ("head", "base"):
            self.current[side]["repo"]["owner"] = dict(account)
        return {"state": "COMMENTED", "id": review_id, "user": account,
                "author_association": "OWNER", "commit_id": "a" * 40,
                "submitted_at": "2026-01-01T00:00:00Z",
                "pull_request_url": "https://api.github.com/repos/fr-meyer/openclaw/pulls/7",
                "body": f"OpenClaw {action} #7 head={'a' * 40} base=main@{'b' * 40}"}

    def test_explicit_owner_decision_accepts_exact_release_without_granting_merge(self):
        self.reviews = [self.owner_review()]
        self.current["body"] = pr.template("release", "fr-meyer", "main", "review contract", [])
        self.current["head"]["ref"] = self.run["head_branch"] = "candidate/review"
        self.run["pull_requests"][0]["head"]["ref"] = "candidate/review"
        for job in self.jobs:
            job["head_branch"] = "candidate/review"
        self.evidence.update(kind="release", headRef="candidate/review")
        with self.assertRaisesRegex(pr.Refusal, "inventory binding"):
            self.assess()
        self.evidence["inventorySha256"] = "c" * 64
        result = self.assess()
        self.assertEqual(result["approvalSource"], "sole_maintainer_review")
        self.assertEqual(result["maintainerReviewId"], 33)
        self.assertEqual(result["reviewState"], "approved_exact_head")
        self.assertTrue(result["nativeCI"]["required"])
        self.assertFalse(result["mergeAuthorized"])
        self.assertFalse(result["finalMainIntegrationAccepted"])

    def test_owner_signoff_on_dev_is_specific_to_target_and_fork(self):
        self.reviews = [self.owner_review()]
        self.evidence["target"] = self.current["base"]["ref"] = "dev"
        self.current["body"] = pr.template("task", "fr-meyer", "dev", "review contract", [])
        with self.assertRaisesRegex(pr.Refusal, "current-head approval"):
            self.assess()
        review = self.reviews[0]
        review["body"] = review["body"].replace("main@", "dev@")
        self.assertEqual(self.assess()["maintainerReviewId"], review["id"])
        with patch.dict(self.current["base"]["repo"], id=1), self.assertRaises(pr.Refusal):
            self.assess()

    def test_owner_signoff_requires_submitted_review_and_exact_identity_and_revision(self):
        review = self.owner_review()
        body = review["body"]
        for change in ({"body": "looks good"}, {"body": body + " later"},
                       {"body": body.replace("#7", "#8")}, {"body": body.replace("main@", "next@")},
                       {"body": body.replace("a" * 40, "c" * 40)},
                       {"body": body.replace("b" * 40, "c" * 40)},
                       {"state": "PENDING"}, {"state": "APPROVED"}, {"state": "DISMISSED"},
                       {"id": 0}, {"submitted_at": None}, {"pull_request_url": "issues/7"},
                       {"author_association": "MEMBER"}, {"commit_id": "c" * 40},
                       {"user": dict(review["user"], type="Bot")},
                       {"user": dict(review["user"], login="other")},
                       {"user": dict(review["user"], id=1)}):
            with self.subTest(change=change), self.assertRaises(pr.Refusal):
                self.reviews = [dict(review, **change)]
                self.assess()
        self.reviews = [review]
        for target, fields in ((self.current, {"draft": True}), (self.evidence, {"draft": True}),
                               (self.current["user"], {"id": 1}),
                               (self.current["base"]["repo"]["owner"], {"id": 1}),
                               (self.current["head"]["repo"], {"id": 1})):
            with patch.dict(target, fields), self.assertRaises(pr.Refusal):
                self.assess()

    def test_owner_decision_preserves_change_requests_ci_and_dependencies(self):
        self.reviews = [self.owner_review()]
        with patch.dict(self.jobs[0], conclusion="failure"), self.assertRaisesRegex(pr.Refusal, "native CI"):
            self.assess()
        with patch.dict(self.jobs[0]["steps"][1], conclusion="failure"), self.assertRaises(pr.Refusal):
            self.assess()
        self.reviews.append(dict(self.reviews[0], user={"login": "reviewer", "type": "User"},
                                 id=34, state="CHANGES_REQUESTED"))
        with self.assertRaisesRegex(pr.Refusal, "outstanding change request"):
            self.assess()
        self.reviews.pop()
        deps = [{"number": 8, "headSha": "d" * 40}]
        self.evidence["dependsOn"] = deps
        self.current["body"] = pr.template("task", "fr-meyer", "main", "review contract", ["8:" + "d" * 40])
        with self.assertRaisesRegex(pr.Refusal, "dependency"):
            self.assess()

    def test_owner_withdrawal_blocks_until_explicit_resubmission(self):
        approval = self.owner_review()
        self.reviews += [self.owner_review("withdraw", 34), approval, dict(approval, body="Thanks", id=35)]
        with self.assertRaisesRegex(pr.Refusal, "withdrawn"):
            self.assess()
        self.reviews.append(self.owner_review("approve", 36))
        self.assertEqual(self.assess()["maintainerReviewId"], 36)

    def test_live_job_pages_keep_full_order_count_and_bound(self):
        def inventory(count, changed=None, short=None):
            def fetch(path):
                self.assertTrue(path.startswith("jobs?per_page=25&page="))
                page = int(path.rsplit("=", 1)[1])
                start = (page - 1) * 25
                rows = list(range(start, min(start + 25, count)))
                return {"total_count": count + int(page == changed),
                        "jobs": rows[:-1] if page == short else rows}
            return pr.pages(fetch, "jobs", "jobs", per_page=25)
        for count in (1, 25, 26, 259, 1000):
            self.assertEqual(inventory(count), list(range(count)))
        for count, changed, short in ((0, None, None), (1001, None, None), (259, 7, None),
                                      (259, None, 7), (259, None, 11)):
            with self.assertRaises(pr.Refusal):
                inventory(count, changed, short)

    def test_live_owner_review_rechecked_across_pages(self):
        decision = self.owner_review()
        withdrawal = self.owner_review("withdraw", 34)
        pages = [[decision], [decision], [decision], [decision, withdrawal]]
        def fetch(path):
            if "/reviews?" in path:
                if path.endswith("page=1"):
                    return [{"state": "COMMENTED", "body": "Thanks"}] * 100
                self.assertTrue(path.endswith("page=2"))
                return pages.pop(0)
            if "/jobs?" in path:
                return {"jobs": self.jobs, "total_count": len(self.jobs)}
            return self.run if "/actions/" in path else self.current
        self.assertEqual(pr.assess_live(self.evidence, fetch)["maintainerReviewId"], 33)
        with self.assertRaisesRegex(pr.Refusal, "reviews changed"):
            pr.assess_live(self.evidence, fetch)

    def test_main_requires_no_app_but_retains_exact_review_and_ci(self):
        result = self.assess()
        self.assertEqual(result["pullfrog"], {"required": False, "state": "not_applicable_fork",
                                             "providerInvoked": False})
        self.assertTrue(result["nativeCI"]["required"])
        self.assertEqual(result["reviewState"], "approved_exact_head")
        self.assertFalse(result["mergeAuthorized"])
        self.assertFalse(result["finalMainIntegrationAccepted"])

    def test_live_read_uses_only_pr_ci_and_formal_reviews(self):
        prefix = "repos/fr-meyer/openclaw"
        routes = {
            f"{prefix}/pulls/7": self.current,
            f"{prefix}/actions/runs/9": self.run,
            f"{prefix}/actions/runs/9/attempts/1/jobs?per_page=25&page=1": {
                "jobs": self.jobs, "total_count": len(self.jobs)},
            f"{prefix}/pulls/7/reviews?per_page=100&page=1": self.reviews,
        }
        calls = []
        def fetch(path):
            calls.append(path)
            return routes[path]
        with patch.object(pr, "github_read_json", side_effect=AssertionError("extra reader")):
            self.assertEqual(pr.assess_live(self.evidence, fetch), self.assess())
        self.assertCountEqual(calls, [*routes, f"{prefix}/pulls/7"])

    def test_offline_fork_assessment_requires_the_full_inventory_without_app_data(self):
        with tempfile.TemporaryDirectory() as directory:
            def evaluate(jobs):
                command = [sys.executable, "-B", str(Path(pr.__file__).resolve()), "assess"]
                for key, value in (("pr", self.current), ("evidence", self.evidence),
                                   ("run", self.run), ("jobs", jobs), ("reviews", self.reviews)):
                    path = Path(directory) / (key + ".json")
                    path.write_text(json.dumps(value))
                    command.extend(["--" + key, str(path)])
                return subprocess.run(command, capture_output=True, text=True)
            combined = {"total_count": len(self.jobs), "jobs": self.jobs}
            result = evaluate(combined)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), self.assess())
            for bad in (self.jobs, dict(combined, total_count=4), dict(combined, jobs=self.jobs[1:])):
                refusal = evaluate(bad)
                self.assertEqual(refusal.returncode, 1)
                self.assertIn("Fork PR refused", refusal.stderr)

    def test_approval_cannot_be_absent_stale_or_from_an_app(self):
        approved = self.reviews[0]
        for wrong in ([], [dict(approved, commit_id="c" * 40)],
                      [dict(approved, user={"login": "review[bot]", "type": "Bot"})],
                      [dict(approved, user={"login": "fr-meyer", "type": "User"})]):
            with self.subTest(reviews=wrong):
                self.reviews = wrong
                with self.assertRaisesRegex(pr.Refusal, "current-head approval"):
                    self.assess()

    def test_outstanding_change_request_still_blocks(self):
        self.reviews.append({"id": 22, "user": {"login": "other", "type": "User"},
                             "state": "CHANGES_REQUESTED", "commit_id": "a" * 40})
        with self.assertRaisesRegex(pr.Refusal, "outstanding change request"):
            self.assess()

    def test_comments_do_not_replace_formal_decisions(self):
        approval = self.reviews[0]
        for state in ("COMMENTED", "PENDING"):
            self.reviews = [approval, dict(approval, id=22, state=state)]
            self.assertEqual(self.assess()["reviewState"], "approved_exact_head")
            self.reviews.extend([
                dict(approval, id=23, user={"login": "other", "type": "User"},
                     state="CHANGES_REQUESTED"),
                dict(approval, id=24, user={"login": "other", "type": "User"}, state=state),
            ])
            with self.assertRaisesRegex(pr.Refusal, "outstanding change request"):
                self.assess()

    def test_dismissal_clears_approval_regardless_of_login_capitalization(self):
        self.reviews.append(dict(self.reviews[0], id=22, state="DISMISSED",
                                 user={"login": "Reviewer", "type": "User"}))
        with self.assertRaisesRegex(pr.Refusal, "current-head approval"):
            self.assess()

    def test_assigned_owner_does_not_establish_missing_author(self):
        self.current["user"] = {}
        self.current["assignees"] = [{"login": "fr-meyer"}]
        with self.assertRaisesRegex(pr.Refusal, "PR author"):
            self.assess()

    def test_no_app_approval_on_other_fork_targets(self):
        self.evidence["target"] = self.current["base"]["ref"] = "dev"
        self.current["body"] = pr.template("task", "fr-meyer", "dev", "review contract", [])
        result = self.assess()
        self.assertFalse(result["pullfrog"]["required"])
        self.assertFalse(result["nativeCI"]["required"])
        for user in ({"login": "pullfrog[bot]", "type": "Bot"},
                     {"login": "fr-meyer", "type": "User"},
                     {"login": "reviewer"}):
            with self.subTest(user=user), patch.dict(self.reviews[0], user=user):
                with self.assertRaisesRegex(pr.Refusal, "current-head approval"):
                    self.assess()

    def test_app_author_can_have_assigned_owner_and_independent_reviewer(self):
        self.current["user"] = {"login": "dependabot[bot]", "type": "Bot"}
        self.current["assignees"] = [{"login": "fr-meyer"}]
        self.assertEqual(self.assess()["reviewState"], "approved_exact_head")

    def test_native_check_cannot_be_replaced_or_skipped(self):
        for patch_run in ({"event": "workflow_dispatch"}, {"status": "in_progress"},
                          {"head_sha": "f" * 40}, {"path": ".github/workflows/other.yml"},
                          {"run_attempt": 2}, {"conclusion": "failure"}):
            with self.subTest(run=patch_run), patch.dict(self.run, patch_run):
                with self.assertRaises(pr.Refusal):
                    self.assess()
        for state in ("failure", "skipped", "cancelled"):
            with self.subTest(state=state), patch.dict(self.jobs[0], conclusion=state):
                with self.assertRaises(pr.Refusal):
                    self.assess()

    def test_wrong_fork_or_moved_revision_is_refused(self):
        for ref in ("head", "base"):
            for field in ({"full_name": "openclaw/openclaw"}, {"id": 1}):
                with self.subTest(ref=ref, field=field), patch.dict(self.current[ref]["repo"], field):
                    with self.assertRaisesRegex(pr.Refusal, "repository"):
                        self.assess()
            with patch.dict(self.current[ref], sha="f" * 40):
                with self.assertRaisesRegex(pr.Refusal, "advanced"):
                    self.assess()
        with patch.dict(self.evidence, repositoryId=1):
            with self.assertRaises(pr.Refusal):
                self.assess()


if __name__ == "__main__":
    unittest.main()
