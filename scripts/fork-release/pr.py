#!/usr/bin/env python3
"""Read-only PR intent, exact-head evidence, and changed-diff reuse checks."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.request import Request, urlopen

from release import Refusal, SHA, manifest_at, matches, need, sha256

LOGIN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?\Z")
BRANCH = re.compile(r"[A-Za-z0-9._/-]{1,128}\Z")
MARKER = re.compile(r"<!-- fork-task-intent-v1\s*(\{[^<>]*\})\s*-->", re.DOTALL)
EVENTS = {"opened", "reopened", "synchronize", "ready_for_review", "converted_to_draft",
          "edited", "assigned", "unassigned"}
# Only the existing native upstream CI, never the retired fork pipeline.
WORKFLOW = ".github/workflows/ci.yml"
REPOSITORY_ID = 1309456040
FORK_OWNER_ID = 26621962
SUBMITTED_AT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")


def git(root, *args, binary=False):
    result = subprocess.run(["git", "--no-replace-objects", "-C", str(root), *args], capture_output=True, check=True,
                            env={**os.environ, "GIT_NO_LAZY_FETCH": "1"})
    return result.stdout if binary else result.stdout.decode().strip()


def intent_from_body(body):
    need(isinstance(body, str), "missing PR body")
    found = MARKER.findall(body)
    need(len(found) == 1, "PR body needs one fork-task-intent-v1 declaration")
    try:
        intent = json.loads(found[0])
    except json.JSONDecodeError as error:
        raise Refusal("invalid PR intent JSON") from error
    need(type(intent) is dict and set(intent) == {"kind", "owner", "target", "scope", "dependsOn"}, "invalid PR intent fields")
    need(intent["kind"] in ("task", "release"), "invalid PR kind")
    need(matches(LOGIN, intent["owner"]), "invalid PR owner")
    need(matches(BRANCH, intent["target"]) and ".." not in intent["target"].split("/"), "invalid PR target")
    need(intent["kind"] != "release" or intent["target"] == "main", "release PR must target fork main")
    need(type(intent["scope"]) is str and 1 <= len(intent["scope"]) <= 240 and all(character not in intent["scope"] for character in "\n<>"), "invalid PR scope")
    dependencies = intent["dependsOn"]
    need(type(dependencies) is list and len(dependencies) <= 8, "too many PR dependencies")
    numbers = set()
    for dependency in dependencies:
        need(type(dependency) is dict and set(dependency) == {"number", "headSha"}, "invalid dependency declaration")
        need(type(dependency["number"]) is int and dependency["number"] > 0 and matches(SHA, dependency["headSha"]), "invalid dependency identity")
        need(dependency["number"] not in numbers, "duplicate PR dependency")
        numbers.add(dependency["number"])
    return intent


def event_identity(event, intent):
    pr = event.get("pull_request")
    need(type(pr) is dict and event.get("action") in EVENTS, "unsupported PR event")
    need(event.get("repository", {}).get("full_name") == "fr-meyer/openclaw", "wrong PR repository")
    head, base = pr.get("head", {}), pr.get("base", {})
    need(head.get("repo", {}).get("full_name") == "fr-meyer/openclaw", "external PR head is not admitted")
    need(base.get("repo", {}).get("full_name") == "fr-meyer/openclaw", "wrong PR base repository")
    need(matches(SHA, head.get("sha")) and matches(SHA, base.get("sha")), "invalid PR head/base")
    need(type(pr.get("number")) is int and pr["number"] > 0, "invalid PR number")
    need(type(pr.get("draft")) is bool, "missing PR draft state")
    need(base.get("ref") == intent["target"], "PR target differs from declared target")
    need(pr.get("user", {}).get("login") == intent["owner"] or intent["owner"] in
         {item.get("login") for item in pr.get("assignees", [])}, "declared owner is not PR author or assignee")
    prefix = "candidate/" if intent["kind"] == "release" else "task/"
    need(isinstance(head.get("ref"), str) and head["ref"].startswith(prefix), "PR branch has wrong task kind")
    need(pr["number"] not in {item["number"] for item in intent["dependsOn"]}, "PR depends on itself")
    return pr, head, base


def intake(event, run):
    intent = intent_from_body(event.get("pull_request", {}).get("body"))
    pr, head, base = event_identity(event, intent)
    if intent["target"] == "main" or run:
        need(type(run) is dict and matches(SHA, run.get("workflowSha")), "invalid workflow identity")
        need(all(type(run.get(key)) is int and run[key] > 0 for key in ("runId", "attempt", "checkRunId")), "invalid check identity")
    return {
        "schema": "openclaw.fork-task-pr-evidence.v1",
        "repository": "fr-meyer/openclaw",
        "repositoryId": REPOSITORY_ID,
        "prNumber": pr["number"],
        "kind": intent["kind"],
        "owner": intent["owner"],
        "scope": intent["scope"],
        "target": intent["target"],
        "dependsOn": intent["dependsOn"],
        "draft": pr["draft"],
        "headRef": head["ref"],
        "headSha": head["sha"],
        "baseSha": base["sha"],
        "run": run,
    }


def release_seal(evidence, manifest_path, checkout):
    need(evidence["kind"] == "release", "only candidate PRs have release seals")
    manifest, manifest_hash = manifest_at(manifest_path)
    validate_binding(manifest_path, checkout)
    import preflight
    inventory_path = Path(manifest_path).with_name("patch-inventory.json")
    _, inventory_hash = preflight.inventory_at(inventory_path, manifest, manifest_hash, checkout, check_head=False)
    review = manifest.get("review")
    need(review is not None and review["prNumber"] == evidence["prNumber"] and review["baseSha"] == evidence["baseSha"], "manifest PR/base differs from event")
    need(git(checkout, "rev-parse", "HEAD") == evidence["headSha"], "checkout is not the PR head")
    need(git(checkout, "show", "-s", "--format=%P", "HEAD") == manifest["source"]["commit"], "PR head must be a single metadata seal commit")
    changed = git(checkout, "diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD").splitlines()
    metadata = ["scripts/fork-release/manifest.json", "scripts/fork-release/patch-inventory.json"]
    need(changed == metadata, "seal commit must change exactly manifest and inventory")
    for name, path in zip(metadata, (manifest_path, inventory_path)):
        need(Path(path).resolve() == (Path(checkout) / name).resolve(), "metadata path escaped checkout")
        need(Path(path).read_bytes() == git(checkout, "show", f"HEAD:{name}", binary=True),
             "metadata differs from committed PR head")
    need(git(checkout, "cat-file", "-t", evidence["baseSha"]) == "commit", "PR base commit is unavailable")
    product_diff = git(checkout, "diff", "--binary", "--full-index", "--no-ext-diff",
                       evidence["baseSha"], manifest["source"]["commit"], binary=True)
    changed_digest = sha256(product_diff)
    need(changed_digest == review["changedDiffSha256"], "changed product diff differs from manifest")
    return {**evidence, "sourceSha": manifest["source"]["commit"],
            "sourceTree": manifest["source"]["tree"], "manifestSha256": manifest_hash,
            "inventorySha256": inventory_hash, "changedDiffSha256": changed_digest}


def offline_release_seal(manifest_path, checkout):
    manifest, _ = manifest_at(manifest_path)
    review = manifest.get("review")
    need(review is not None, "candidate manifest has no PR review binding")
    head_sha = git(checkout, "rev-parse", "HEAD")
    return release_seal({"kind": "release", "prNumber": review["prNumber"],
                         "baseSha": review["baseSha"], "headSha": head_sha},
                        manifest_path, checkout)


def derived_binding(manifest, checkout, source_sha, base_sha):
    """Verify the declared merge or derive the linear chain, and bind the full PR diff."""
    need(matches(SHA, source_sha) and matches(SHA, base_sha), "invalid source or PR base")
    source_base = manifest["source"]["baseCommit"]
    for commit in (source_base, source_sha, base_sha):
        need(git(checkout, "cat-file", "-t", commit) == "commit", "binding commit is unavailable")
    if "merge" in manifest["source"]:
        from release import check_source_graph
        need(source_sha == manifest["source"]["commit"], "merge source cannot be silently rebound")
        check_source_graph(manifest["source"], checkout)
        product_diff = git(checkout, "diff", "--binary", "--full-index", "--no-ext-diff",
                           base_sha, source_sha, binary=True)
        return {"source": manifest["source"], "changedDiffSha256": sha256(product_diff)}
    chain = git(checkout, "rev-list", "--reverse", f"{source_base}..{source_sha}").splitlines()
    need(1 <= len(chain) <= 64, "binding patch chain is empty or exceeds 64 commits")
    parent = source_base
    patches = []
    for commit in chain:
        need(git(checkout, "show", "-s", "--format=%P", commit) == parent,
             "binding patch chain is not linear from source base")
        patches.append({"commit": commit, "tree": git(checkout, "rev-parse", f"{commit}^{{tree}}")})
        parent = commit
    need(parent == source_sha, "binding source is outside patch chain")
    product_diff = git(checkout, "diff", "--binary", "--full-index", "--no-ext-diff",
                       base_sha, source_sha, binary=True)
    return {"source": {"baseCommit": source_base,
                       "baseTree": git(checkout, "rev-parse", f"{source_base}^{{tree}}"),
                       "patches": patches, "commit": source_sha,
                       "tree": patches[-1]["tree"]},
            "changedDiffSha256": sha256(product_diff)}


def generate_binding(manifest_path, checkout, candidate, pr_number, base_sha):
    """Generate a proposed manifest; never silently rebind another candidate or PR."""
    manifest = json.loads(Path(manifest_path).read_text())
    need(type(manifest) is dict and manifest.get("candidate") == candidate,
         "candidate identity differs from requested binding")
    need(type(pr_number) is int and pr_number > 0 and matches(SHA, base_sha),
         "invalid PR binding identity")
    old = manifest.get("review")
    need(old is None or (old.get("prNumber") == pr_number and old.get("baseSha") == base_sha),
         "existing PR/base binding cannot be silently changed")
    source_sha = git(checkout, "rev-parse", "HEAD")
    derived = derived_binding(manifest, checkout, source_sha, base_sha)
    manifest["source"] = derived["source"]
    manifest["review"] = {"prNumber": pr_number, "baseSha": base_sha,
                          "changedDiffSha256": derived["changedDiffSha256"]}
    return manifest


def validate_binding(manifest_path, checkout):
    manifest, manifest_hash = manifest_at(manifest_path)
    review = manifest.get("review")
    need(review is not None, "candidate manifest has no PR review binding")
    derived = derived_binding(manifest, checkout, manifest["source"]["commit"], review["baseSha"])
    need(manifest["source"] == derived["source"], "source binding is stale")
    need(review["changedDiffSha256"] == derived["changedDiffSha256"], "changed diff binding is stale")
    return {"candidate": manifest["candidate"], "prNumber": review["prNumber"],
            "baseSha": review["baseSha"], "sourceSha": manifest["source"]["commit"],
            "sourceTree": manifest["source"]["tree"],
            "changedDiffSha256": derived["changedDiffSha256"], "manifestSha256": manifest_hash}


def native_workflow_contract(workflows):
    """Exact accepted upstream admission source, not obsolete guard spelling.

    Pins represent supported source, NOT a remote enabled-state or CI receipt.
    Unknown admission changes require explicit source reconciliation. No claim
    is made that upstream ClawSweeper suppresses draft dispatch: it does not.
    """
    policy = json.loads(Path(__file__).with_name("native-ci-contract.json").read_text())
    need(policy.get("repository") == "fr-meyer/openclaw" and
         policy.get("repositoryId") == REPOSITORY_ID, "wrong native CI policy identity")
    need(set(workflows) == set(policy["workflows"]), "opening preflight lacks base workflows")
    for path, pin in policy["workflows"].items():
        raw = workflows[path]
        need(type(raw) is bytes and sha256(raw) == pin["sha256"],
             "native upstream admission source changed: " + path)
    return {"nativeCI": WORKFLOW, "admission": "pinned_supported_upstream_source",
            "workflows": {path: sha256(raw) for path, raw in workflows.items()},
            "securityReview": "retained", "externalReviewInvoked": False,
            "draftDispatchSuppression": "not_asserted_by_upstream_contract"}


def opening_preflight(base_checkout, base_sha, target="main"):
    """Check the exact supported base admission without invoking any provider."""
    need(matches(SHA, base_sha) and git(base_checkout, "rev-parse", "HEAD") == base_sha,
         "opening preflight checkout differs from declared PR base")
    need(matches(BRANCH, target) and ".." not in target.split("/"), "invalid PR target")
    policy = json.loads(Path(__file__).with_name("native-ci-contract.json").read_text())
    try:
        workflows = {path: git(base_checkout, "show", "HEAD:" + path, binary=True)
                     for path in policy["workflows"]}
    except subprocess.CalledProcessError as error:
        raise Refusal("opening preflight lacks base workflows") from error
    checked = native_workflow_contract(workflows)
    return {"repository": "fr-meyer/openclaw", "repositoryId": REPOSITORY_ID,
            "baseSha": base_sha, "target": target, **checked,
            "nativePRCIRequired": target == "main",
            "pullfrogRequired": False,
            "pullfrogInvocation": "none, this preflight is read-only"}


def reusable_changed_diff(previous, current):
    for evidence in (previous, current):
        need(evidence.get("schema") == "openclaw.fork-task-pr-evidence.v1" and evidence.get("kind") == "release", "invalid release review evidence")
    return all(previous.get(key) == current.get(key) for key in
               ("repository", "prNumber", "baseSha", "sourceTree", "changedDiffSha256"))


def template(kind, owner, target, scope, dependencies):
    declared = []
    for item in dependencies:
        number, separator, head_sha = item.partition(":")
        need(separator == ":" and number.isdecimal(), "dependency must be NUMBER:HEAD_SHA")
        declared.append({"number": int(number), "headSha": head_sha})
    intent = {"kind": kind, "owner": owner, "target": target,
              "scope": scope, "dependsOn": declared}
    marker = f"<!-- fork-task-intent-v1\n{json.dumps(intent, sort_keys=True)}\n-->"
    intent_from_body(marker)
    return (f"## Scope\n\n{scope}\n\n## Owner and dependencies\n\n"
            f"Owner: @{owner}\n\nDependencies: "
            + (", ".join(f"#{item['number']} at `{item['headSha']}`" for item in declared) if declared else "None")
            + "\n\n## Review\n\nTrack this work in one draft PR. Record the exact head/base check run, "
              "review the changed diff, and resolve dependencies before merge. "
              "Main or master merge always needs an explicit user decision.\n\n" + marker + "\n")


def assess_native_ci(evidence, pr, run, jobs):
    """Exact native CI component; not review, merge or release acceptance."""
    need(all(type(evidence["run"].get(key)) is int and evidence["run"][key] > 0
             for key in ("runId", "attempt", "checkRunId")), "invalid native CI identifiers")
    need(type(run.get("id")) is int and type(run.get("run_attempt")) is int,
         "invalid native CI run or attempt")
    need(run.get("id") == evidence["run"]["runId"] and run.get("run_attempt") == evidence["run"]["attempt"], "check run identity changed")
    need(run.get("event") == "pull_request" and run.get("conclusion") == "success", "PR check run is not successful")
    need(evidence.get("repositoryId") == REPOSITORY_ID and
         all(type(run.get(key)) is dict and run[key].get("id") == REPOSITORY_ID and
             run[key].get("full_name") == evidence["repository"]
             for key in ("repository", "head_repository")), "check run repository changed")
    need(run.get("head_branch") == evidence["headRef"], "check run branch changed")
    # PR runs may execute the current synthetic merge ref instead of the head.
    run_sha = run.get("head_sha")
    need(matches(SHA, run_sha) and run_sha in (evidence["headSha"], pr.get("merge_commit_sha")),
         "check run commit changed")
    associated = run.get("pull_requests")
    need(type(associated) is list, "check run lacks PR association")
    matching_prs = [item for item in associated if type(item) is dict and
                    type(item.get("number")) is int and item["number"] == evidence["prNumber"]]
    need(len(matching_prs) == 1 and
         all(type(matching_prs[0].get(side)) is dict and
             matching_prs[0][side].get("sha") == evidence[side + "Sha"] and
             matching_prs[0][side].get("ref") == ref and
             type(matching_prs[0][side].get("repo")) is dict and
             matching_prs[0][side]["repo"].get("id") == REPOSITORY_ID
             for side, ref in (("head", evidence["headRef"]), ("base", evidence["target"]))),
         "check run PR/head/base association changed")
    need(run.get("path", "").split("@", 1)[0] == WORKFLOW and run.get("name") == "CI" and
         type(run.get("workflow_id")) is int and run["workflow_id"] > 0,
         "wrong native upstream PR check workflow")
    need(matches(SHA, evidence["run"].get("workflowSha")) and
         evidence["run"]["workflowSha"] in (evidence["headSha"], pr.get("merge_commit_sha")),
         "native CI workflow source differs from current head/merge commit")
    need(run.get("status") == "completed", "native CI run is incomplete")
    need(type(jobs) is list and jobs and all(type(job) is dict and job.get("status") == "completed" and
         job.get("conclusion") in ("success", "skipped", "neutral") for job in jobs),
         "native CI jobs are failed, cancelled or incomplete")
    checks = f"https://api.github.com/repos/{evidence['repository']}/check-runs/"
    job_ids, check_urls = set(), set()
    for job in jobs:
        job_id, url = job.get("id"), job.get("check_run_url")
        need(type(job_id) is int and job_id > 0 and job_id not in job_ids and
             isinstance(url, str) and re.fullmatch(re.escape(checks) + r"[1-9][0-9]*", url) and
             url not in check_urls, "missing or duplicate native job or check identity")
        need(type(job.get("run_id")) is int and job["run_id"] == run["id"] and
             type(job.get("run_attempt")) is int and job["run_attempt"] == run["run_attempt"] and
             job.get("head_sha") == run_sha and job.get("head_branch") == evidence["headRef"] and
             job.get("workflow_name") == run["name"], "native job belongs to another execution")
        job_ids.add(job_id)
        check_urls.add(url)

    def successful_job(name):
        selected = [job for job in jobs if job.get("name") == name]
        need(len(selected) == 1 and selected[0]["conclusion"] == "success",
             "expected one successful native job: " + name)
        return selected[0]

    successful_job("preflight")
    successful_job("security-fast")
    gate = successful_job("openclaw/ci-gate")
    need(gate["check_run_url"] == checks + str(evidence["run"]["checkRunId"]),
         "exact PR check must be openclaw/ci-gate")
    steps = gate.get("steps")
    need(type(steps) is list and all(type(step) is dict for step in steps), "missing CI gate steps")
    for name in ("Verify selected CI lanes", "Confirm validated workflow revision"):
        proof = [step for step in steps if step.get("name") == name]
        need(len(proof) == 1 and proof[0].get("status") == "completed" and
             proof[0].get("conclusion") == "success", "CI gate lacks full validation: " + name)
    return {"required": True, "workflow": WORKFLOW, "runId": run["id"],
            "attempt": run["run_attempt"], "checkRunId": evidence["run"]["checkRunId"]}


def fork_owner(account):
    return (isinstance(account, dict) and account.get("type") == "User" and
            account.get("login") == "fr-meyer" and account.get("id") == FORK_OWNER_ID)


def maintainer_decision(evidence, pr, review):
    """Recognize only submitted owner reviews on this owner's own fork PR."""
    if not (review.get("state") == "COMMENTED" and review.get("author_association") == "OWNER"
            and fork_owner(review.get("user")) and fork_owner(pr.get("user"))
            and evidence["owner"] == "fr-meyer" and evidence.get("repositoryId") == REPOSITORY_ID
            and all(pr[ref]["repo"].get("id") == REPOSITORY_ID and
                    fork_owner(pr[ref]["repo"].get("owner")) for ref in ("head", "base"))
            and type(review.get("id")) is int and review["id"] > 0
            and matches(SUBMITTED_AT, review.get("submitted_at"))
            and review.get("commit_id") == evidence["headSha"]
            and review.get("pull_request_url") ==
            f"https://api.github.com/repos/{evidence['repository']}/pulls/{evidence['prNumber']}"):
        return None
    binding = (f"#{evidence['prNumber']} head={evidence['headSha']} "
               f"base={evidence['target']}@{evidence['baseSha']}")
    for action in ("approve", "withdraw"):
        expected = f"OpenClaw {action} {binding}"
        if review.get("body") in (expected, expected + "\n", expected + "\r\n"):
            return action
    return None


def assess_current(evidence, pr, reviews, run, jobs, dependencies=()):
    need(evidence.get("schema") == "openclaw.fork-task-pr-evidence.v1" and
         evidence.get("repository") == "fr-meyer/openclaw" and
         matches(SHA, evidence.get("headSha")) and matches(SHA, evidence.get("baseSha")),
         "invalid PR evidence")
    if evidence.get("kind") == "release":
        need(matches(re.compile(r"[0-9a-f]{64}\Z"), evidence.get("inventorySha256")),
             "release check lacks inventory binding")
    need(pr.get("number") == evidence["prNumber"] and pr.get("state") == "open", "PR is no longer open")
    current_intent = intent_from_body(pr.get("body"))
    need(all(current_intent[key] == evidence.get(key) for key in
             ("kind", "owner", "target", "scope", "dependsOn")),
         "PR intent changed after the exact check")
    need(pr.get("head", {}).get("sha") == evidence["headSha"] and pr.get("base", {}).get("sha") == evidence["baseSha"], "PR head/base advanced")
    need(pr.get("head", {}).get("ref") == evidence["headRef"] and pr.get("base", {}).get("ref") == evidence["target"], "PR branch or target changed")
    need(pr.get("head", {}).get("repo", {}).get("full_name") == evidence["repository"] and pr.get("base", {}).get("repo", {}).get("full_name") == evidence["repository"], "PR repository changed")
    owner = evidence["owner"]
    need((pr.get("user") or {}).get("login") == owner or owner in {item.get("login") for item in pr.get("assignees", [])}, "declared owner is not PR author or assignee")
    if evidence["target"] == "main":
        need(evidence.get("repositoryId") == REPOSITORY_ID and
             all(pr[ref]["repo"].get("id") == REPOSITORY_ID for ref in ("head", "base")),
             "PR repository identity changed")
    native_ci = (assess_native_ci(evidence, pr, run, jobs)
                 if evidence["target"] == "main" else
                 {"required": False, "state": "not_applicable_non_main"})
    author = (pr.get("user") or {}).get("login")
    app_author = ((pr.get("user") or {}).get("type") == "Bot" and isinstance(author, str)
                  and author.endswith("[bot]") and matches(LOGIN, author[:-5]))
    need(matches(LOGIN, author) or app_author, "missing or invalid PR author")
    latest = {}
    decision = decision_id = None
    for review in sorted(reviews, key=lambda item: (item.get("submitted_at") or "", item.get("id") or 0)):
        if review.get("state") in ("COMMENTED", "PENDING"):
            action = maintainer_decision(evidence, pr, review)
            if action:
                decision, decision_id = action, review["id"]
            continue  # A comment never clears a formal change request.
        need(review.get("state") in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"),
             "unrecognized formal review state")
        user = (review.get("user") or {}).get("login")
        need(isinstance(user, str) and user.strip(), "missing reviewer identity")
        latest[user.casefold()] = review
    need(not any(review.get("state") == "CHANGES_REQUESTED" for review in latest.values()), "outstanding change request")
    need(decision != "withdraw", "maintainer approval withdrawn")
    if decision == "approve":
        need(pr.get("draft") is False and evidence.get("draft") is False,
             "maintainer sign-off requires a ready PR")
    else:
        need(any(review.get("state") == "APPROVED" and
                 review.get("commit_id") == evidence["headSha"] and
                 review["user"].get("type") == "User" and matches(LOGIN, login) and
                 login != author.casefold()
                 for login, review in latest.items()), "no current-head approval")
    dependency_map = {item.get("number"): item for item in dependencies}
    for declared in evidence["dependsOn"]:
        dependency = dependency_map.get(declared["number"])
        need(dependency is not None and dependency.get("head", {}).get("sha") == declared["headSha"], "dependency head changed or is unverified")
        need(dependency.get("base", {}).get("ref") == evidence["target"] and dependency.get("base", {}).get("repo", {}).get("full_name") == evidence["repository"], "dependency merged toward another target")
        need(dependency.get("merged_at") is not None and dependency.get("state") == "closed", "dependency is not merged")
    return {"schema": "openclaw.fork-task-pr-assessment.v1",
            "repository": evidence["repository"], "prNumber": evidence["prNumber"],
            "headSha": evidence["headSha"], "baseSha": evidence["baseSha"],
            "sourceSha": evidence.get("sourceSha"), "sourceTree": evidence.get("sourceTree"),
            "changedDiffSha256": evidence.get("changedDiffSha256"),
            "inventorySha256": evidence.get("inventorySha256"),
            "runId": native_ci.get("runId"), "attempt": native_ci.get("attempt"),
            "checkRunId": native_ci.get("checkRunId"), "reviewState": "approved_exact_head",
            "approvalSource": "sole_maintainer_review" if decision else "independent_review",
            "maintainerReviewId": decision_id,
            "nativeCI": native_ci,
            "pullfrog": {"required": False, "state": "not_applicable_fork", "providerInvoked": False},
            "finalMainIntegrationAccepted": False,
            "diffReviewReusable": evidence.get("changedDiffSha256") is not None,
            "mergeAuthorized": False}


def github_read_json(path):
    """Read only the fork's REST resources with the existing operator token, if any."""
    from urllib.error import HTTPError, URLError
    need(path.startswith("repos/fr-meyer/openclaw/"), "API path escaped fork")
    headers = {"Accept": "application/vnd.github+json", "Content-Type": "application/json",
               "User-Agent": "openclaw-fork-release-readonly", "X-GitHub-Api-Version": "2022-11-28"}
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = "Bearer " + token
    request = Request("https://api.github.com/" + path, headers=headers)
    try:
        with urlopen(request, timeout=8) as response:
            raw = response.read(2_000_001)
    except (HTTPError, URLError) as error:
        raise Refusal("GitHub read unavailable; use the supported authenticated read-only route") from None
    need(len(raw) <= 2_000_000, "GitHub response exceeds bound")
    return json.loads(raw)


def fetch_public_json(path):
    # Retained API name for embedding compatibility, supports ordinary auth.
    return github_read_json(path=path)


def pages(fetch, path, key=None, *, per_page=100):
    need(per_page in (25, 100), "unsupported GitHub page size")

    def read(page):
        result = fetch(f"{path}?per_page={per_page}&page={page}")
        need(key is None or type(result) is dict, "invalid GitHub collection")
        entries = result.get(key) if key else result
        need(type(entries) is list and len(entries) <= per_page, "invalid GitHub page")
        if key != "jobs":
            return entries
        total = result.get("total_count")
        need(type(total) is int and 0 < total <= 1000, "native job count changed or invalid")
        expected = min(per_page, total - (page - 1) * per_page)
        need(len(entries) == expected, "incomplete native job inventory")
        return entries, total

    if key == "jobs":
        first, total = read(1)
        collected = list(first)
        if total > per_page:
            # Small pages avoid API timeouts. Bound concurrent reads and retain page order.
            last = (total + per_page - 1) // per_page
            with ThreadPoolExecutor(max_workers=3) as pool:
                for entries, count in pool.map(read, range(2, last + 1)):
                    need(count == total, "native job count changed or invalid")
                    collected.extend(entries)
        need(len(collected) == total, "incomplete native job inventory")
        return collected

    collected = []
    for page in range(1, 11):
        entries = read(page)
        collected.extend(entries)
        if len(entries) < per_page:
            return collected
    raise Refusal("GitHub result exceeds ten-page bound")


def offline_jobs(evidence, snapshot):
    if evidence.get("target") != "main":
        return []
    need(type(snapshot) is dict and type(snapshot.get("jobs")) is list and
         type(snapshot.get("total_count")) is int and
         0 < snapshot["total_count"] == len(snapshot["jobs"]) <= 1000,
         "offline assessment requires a complete, counted job snapshot")
    return snapshot["jobs"]


def assess_live(evidence, fetch=fetch_public_json):
    need(evidence.get("repository") == "fr-meyer/openclaw", "wrong evidence repository")
    deadline = time.monotonic() + 45

    def bounded_fetch(path):
        need(time.monotonic() < deadline, "GitHub assessment exceeded time bound")
        return fetch(path)

    prefix = "repos/fr-meyer/openclaw"
    number = evidence["prNumber"]
    pr = bounded_fetch(f"{prefix}/pulls/{number}")
    need(pr.get("base", {}).get("ref") == evidence["target"], "PR target changed")
    run, jobs = {}, []
    if evidence["target"] == "main":
        run_id, attempt = evidence["run"]["runId"], evidence["run"]["attempt"]
        run = bounded_fetch(f"{prefix}/actions/runs/{run_id}")
        jobs = pages(bounded_fetch, f"{prefix}/actions/runs/{run_id}/attempts/{attempt}/jobs", "jobs", per_page=25)
    reviews = pages(bounded_fetch, f"{prefix}/pulls/{number}/reviews")
    dependencies = [bounded_fetch(f"{prefix}/pulls/{item['number']}") for item in evidence["dependsOn"]]
    assessment = assess_current(evidence, pr, reviews, run, jobs, dependencies)
    seen = {number}
    active = {number}
    cache = {item["number"]: item for item in dependencies}

    def visit(declared):
        for item in declared:
            child_number = item["number"]
            need(child_number not in active, "PR dependency cycle")
            child = cache.get(child_number)
            if child is None:
                need(len(cache) < 32, "PR dependency closure exceeds 32 PRs")
                child = cache[child_number] = bounded_fetch(f"{prefix}/pulls/{child_number}")
            need(child.get("number") == child_number and child.get("head", {}).get("sha") == item["headSha"],
                 "transitive dependency head changed")
            need(child.get("base", {}).get("ref") == evidence["target"] and
                 child.get("base", {}).get("repo", {}).get("full_name") == evidence["repository"],
                 "transitive dependency target changed")
            need(child.get("state") == "closed" and child.get("merged_at") is not None,
                 "transitive dependency is not merged")
            if child_number in seen:
                continue
            seen.add(child_number)
            active.add(child_number)
            child_intent = intent_from_body(child.get("body"))
            need(child_intent["target"] == evidence["target"], "transitive dependency declared another target")
            visit(child_intent["dependsOn"])
            active.remove(child_number)

    visit(evidence["dependsOn"])
    if assessment["maintainerReviewId"] is not None:
        need(pages(bounded_fetch, f"{prefix}/pulls/{number}/reviews") == reviews,
             "PR reviews changed during read-only assessment")
    final_pr = bounded_fetch(f"{prefix}/pulls/{number}")
    need(all(final_pr.get(key) == pr.get(key) for key in
             ("state", "body", "head", "base", "draft", "user", "assignees")),
         "PR changed during read-only assessment")
    return assessment


def cli():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("template", "intake", "seal", "seal-offline", "bind", "binding-check", "opening-preflight", "compare", "assess", "assess-live"))
    parser.add_argument("--kind", choices=("task", "release"))
    parser.add_argument("--owner")
    parser.add_argument("--target")
    parser.add_argument("--scope")
    parser.add_argument("--candidate")
    parser.add_argument("--pr-number", type=int)
    parser.add_argument("--base-sha")
    parser.add_argument("--dependency", action="append", default=[])
    parser.add_argument("--event", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--checkout", type=Path)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--pr", type=Path)
    parser.add_argument("--reviews", type=Path)
    parser.add_argument("--run", type=Path)
    parser.add_argument("--jobs", type=Path)
    parser.add_argument("--dependencies", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.command == "template":
        value = template(args.kind, args.owner, args.target, args.scope, args.dependency)
        if args.output:
            args.output.write_text(value)
        else:
            print(value, end="")
        return
    if args.command == "seal-offline":
        value = offline_release_seal(args.manifest, args.checkout)
    elif args.command == "bind":
        need(args.output is not None, "binding proposal requires output path")
        need(args.output.resolve() != args.manifest.resolve(), "binding proposal must use a separate output path")
        value = generate_binding(args.manifest, args.checkout, args.candidate,
                                 args.pr_number, args.base_sha)
    elif args.command == "binding-check":
        value = validate_binding(args.manifest, args.checkout)
    elif args.command == "opening-preflight":
        value = opening_preflight(args.checkout, args.base_sha, args.target or "main")
    elif args.command in ("intake", "seal"):
        event = json.loads(args.event.read_text())
        target = intent_from_body(event.get("pull_request", {}).get("body"))["target"]
        run = json.loads(args.run.read_text()) if args.run else {}
        if target == "main" and not run:
            run = {"runId": int(os.environ["GITHUB_RUN_ID"]), "attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
                   "checkRunId": int(os.environ["CHECK_RUN_ID"]), "workflowSha": os.environ["GITHUB_WORKFLOW_SHA"]}
        value = intake(event, run)
        if args.command == "seal":
            value = release_seal(value, args.manifest, args.checkout)
    elif args.command == "compare":
        value = {"changedDiffReusable": reusable_changed_diff(json.loads(args.previous.read_text()), json.loads(args.evidence.read_text()))}
    elif args.command == "assess-live":
        value = assess_live(json.loads(args.evidence.read_text()))
    else:
        evidence = json.loads(args.evidence.read_text())
        jobs = json.loads(args.jobs.read_text()) if args.jobs else []
        run = json.loads(args.run.read_text()) if args.run else {}
        value = assess_current(evidence, json.loads(args.pr.read_text()),
                               json.loads(args.reviews.read_text()), run,
                               offline_jobs(evidence, jobs),
                               json.loads(args.dependencies.read_text()) if args.dependencies else ())
    output = json.dumps(value, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(output)
    else:
        print(output, end="")


if __name__ == "__main__":
    try:
        cli()
    except (Refusal, OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(f"Fork PR refused: {error}", file=sys.stderr)
        sys.exit(1)
