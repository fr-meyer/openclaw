"""Synthetic component checks. No approval, publisher or live qualification evidence."""

import copy
import unittest

import pr


class NativeCIBindingTests(unittest.TestCase):
    def setUp(self):
        repo = {"id": pr.REPOSITORY_ID, "full_name": "fr-meyer/openclaw"}
        branch = "task/sample"
        sha, base = "a" * 40, "b" * 40
        self.evidence = {"repository": repo["full_name"], "repositoryId": repo["id"],
                         "headRef": branch, "headSha": sha, "baseSha": base, "target": "main",
                         "prNumber": 17, "run": {"runId": 8, "attempt": 1,
                                                "checkRunId": 53, "workflowSha": sha}}
        self.run = {"name": "CI", "id": 8, "run_attempt": 1, "event": "pull_request",
                    "head_sha": sha, "head_branch": branch, "workflow_id": 5, "path": pr.WORKFLOW,
                    "repository": dict(repo), "head_repository": dict(repo),
                    "status": "completed", "conclusion": "success",
                    "pull_requests": [{"number": 17,
                                       "head": {"ref": branch, "sha": sha, "repo": dict(repo)},
                                       "base": {"ref": "main", "sha": base, "repo": dict(repo)}}]}
        self.jobs = [{"id": i, "run_id": 8, "run_attempt": 1, "workflow_name": "CI",
                      "name": name, "head_sha": sha, "head_branch": branch,
                      "status": "completed", "conclusion": "success",
                      "check_run_url": f"https://api.github.com/repos/fr-meyer/openclaw/check-runs/{i+50}"}
                     for i, name in enumerate(("preflight", "security-fast", "openclaw/ci-gate"), 1)]
        self.jobs[2]["steps"] = [{"name": name, "conclusion": "success", "status": "completed"}
                                 for name in ("Verify selected CI lanes", "Confirm validated workflow revision")]

    def check(self, jobs):
        return pr.assess_native_ci(self.evidence, {}, self.run, jobs)

    def test_reject_other_successful_job_or_absent_gate(self):
        self.evidence["run"]["checkRunId"] = 51
        for jobs in (self.jobs, self.jobs[:2]):
            with self.subTest(count=len(jobs)), self.assertRaises(pr.Refusal):
                self.check(jobs)

    def test_incomplete_or_mixed_executions(self):
        for key, value in (("run_id", 9), ("run_attempt", 2), ("run_attempt", True),
                           ("head_sha", "b" * 40), ("head_branch", "another"),
                           ("workflow_name", "other"), ("id", 2),
                           ("check_run_url", self.jobs[1]["check_run_url"]),
                           ("check_run_url", "https://example.invalid/1")):
            with self.subTest(key=key, value=value), self.assertRaises(pr.Refusal):
                self.check([{**self.jobs[0], key: value}] + self.jobs[1:])
        for i in range(len(self.jobs)):
            for mode in ("missing", "skipped", "duplicate"):
                jobs = copy.deepcopy(self.jobs)
                if mode == "missing":
                    jobs.pop(i)
                elif mode == "skipped":
                    jobs[i]["conclusion"] = "skipped"
                else:
                    jobs.append(dict(jobs[i], id=9, check_run_url=jobs[i]["check_run_url"] + "1"))
                with self.subTest(job=i, mode=mode), self.assertRaises(pr.Refusal):
                    self.check(jobs)

    def test_gate_must_complete_both_checks(self):
        for i in (0, 1):
            for mode in ("missing", "duplicate", "skipped", "in_progress"):
                jobs = copy.deepcopy(self.jobs)
                steps = jobs[2]["steps"]
                if mode == "missing":
                    steps.pop(i)
                elif mode == "duplicate":
                    steps.append(steps[i])
                elif mode == "skipped":
                    steps[i]["conclusion"] = mode
                else:
                    steps[i]["status"] = mode
                with self.subTest(step=i, mode=mode), self.assertRaises(pr.Refusal):
                    self.check(jobs)

    def test_job_pagination(self):
        def read(*batches):
            responses = iter({"jobs": list(range(n)), "total_count": total} for n, total in batches)
            return pr.pages(lambda path: next(responses), "jobs", "jobs")
        self.assertEqual(len(read((100, 100))), 100)
        self.assertEqual(len(read((100, 102), (2, 102))), 102)
        for batches in ([(3, 7)], [(2, 1)], [(100, 101), (2, 102)], [(100, 1001)], [(1, True)]):
            with self.subTest(pages=batches), self.assertRaises(pr.Refusal):
                read(*batches)
        with self.assertRaises(pr.Refusal):
            pr.pages(lambda path: [], "jobs", "jobs")

    def test_offline_inventory_requires_an_explicit_count(self):
        self.assertEqual(pr.offline_jobs(self.evidence, {"total_count": 3, "jobs": self.jobs}), self.jobs)
        self.assertEqual(pr.offline_jobs({"target": "dev"}, None), [])
        for bad in (self.jobs, {"jobs": self.jobs}, {"total_count": 100, "jobs": self.jobs},
                    {"total_count": True, "jobs": self.jobs[:1]}, {"total_count": 0, "jobs": []}):
            with self.subTest(payload=bad), self.assertRaises(pr.Refusal):
                pr.offline_jobs(self.evidence, bad)

    def test_association(self):
        for slot in ("head", "base"):
            for key, value in (("ref", "bad"), ("sha", "c" * 40), ("repo", {"id": 1})):
                original = self.run["pull_requests"][0][slot][key]
                self.run["pull_requests"][0][slot][key] = value
                with self.subTest(slot=slot, key=key), self.assertRaises(pr.Refusal):
                    self.check(self.jobs)
                self.run["pull_requests"][0][slot][key] = original

    def test_other_lanes_may_be_skipped_but_gate_id_is_exact(self):
        jobs = self.jobs + [dict(self.jobs[0], id=4, name="other", conclusion="skipped",
                                 check_run_url=self.jobs[0]["check_run_url"] + "1")]
        self.assertEqual(self.check(jobs)["checkRunId"], 53)
