import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import release
import review_graph as graph

HERE = Path(__file__).parent
DRAFT = HERE / "candidates/v2026.12.12-source-only/review-manifest.json"
INVENTORY = HERE / "patch-inventory.json"


class ReviewGraphTests(unittest.TestCase):
    def test_draft_is_never_accepted_as_release_metadata(self):
        self.assertEqual(release.sha256(DRAFT.read_bytes()), graph.DRAFT_SHA256)
        with self.assertRaises(release.Refusal):
            release.manifest_at(DRAFT)

    def test_modified_review_decisions_are_refused_before_git(self):
        with tempfile.TemporaryDirectory() as folder:
            bad = Path(folder) / "review.json"
            for name, value in (("productionEligible", True), ("pending", []), ("history", {})):
                with self.subTest(name):
                    bad.write_text(json.dumps({**json.loads(DRAFT.read_bytes()), name: value}))
                    with self.assertRaisesRegex(release.Refusal, "modified"):
                        graph.audit(bad, INVENTORY, folder, "a" * 40)
            with self.assertRaisesRegex(release.Refusal, "inventory changed"):
                graph.audit(DRAFT, bad, folder, "a" * 40)

    def test_no_implicit_head_or_symbolic_candidate(self):
        for candidate in (None, "HEAD", "HEAD^{tree}", "a" * 39, "--all", "a" * 40 + "\n"):
            with self.subTest(candidate), self.assertRaisesRegex(release.Refusal, "immutable"):
                graph.audit(DRAFT, INVENTORY, HERE, candidate)

    def test_requires_nonshallow_graph_and_a_real_candidate_tree(self):
        with tempfile.TemporaryDirectory() as folder:
            cmd = ["git", "-C", folder]
            subprocess.run(cmd + ["init", "-q", "--bare"], check=True)
            blob = subprocess.check_output(cmd + ["hash-object", "-w", "--stdin"], input=b"tree").decode().strip()
            with self.assertRaisesRegex(release.Refusal, "expected a tree"):
                graph.audit(DRAFT, INVENTORY, folder, blob)
            Path(folder, "shallow").write_text(blob + "\n")
            with self.assertRaisesRegex(release.Refusal, "complete ancestry"):
                graph.audit(DRAFT, INVENTORY, folder, blob)

    def test_refuses_unavailable_tag(self):
        with tempfile.TemporaryDirectory() as folder:
            cmd = ["git", "-C", folder]
            subprocess.run(cmd + ["init", "-q", "--bare"], check=True)
            tree = subprocess.check_output(cmd + ["mktree"], input=b"").decode().strip()
            with self.assertRaisesRegex(release.Refusal, "wrong or missing object"):
                graph.audit(DRAFT, INVENTORY, folder, tree)

    def test_tag_and_boundary_must_match_the_recorded_graph(self):
        draft = json.loads(DRAFT.read_bytes())
        upstream = draft["upstream"]
        tag = f"object {upstream['commit']}\ntype commit\ntag {upstream['tag']}\n".encode()
        with self.assertRaisesRegex(release.Refusal, "tag binding"):
            graph.history(None, lambda *args: b"", draft)
        with self.assertRaisesRegex(release.Refusal, "changed fork graph"):
            graph.history(lambda *args: b"", lambda *args: tag, draft)

    def test_tracks_all_matching_parents_and_distinguishes_a_mode_change(self):
        blob = "e" * 40
        records = {"start": b"100644 file\0", "left": b"100644 file\0", "right": b"100644 file\0",
                   "base": b"100755 file\0"}
        parents = {"start": ["left", "right"], "left": ["base"], "right": ["base"]}
        delta = {"file": {"after": ["100644", blob]}}
        graph.trace_origins(lambda k, _: records[k] + bytes.fromhex(blob),
                            {k: k for k in records}, parents, "start", delta)
        self.assertEqual(delta["file"]["origins"], ["left", "right"])

    def test_paths_with_newlines_are_never_line_split(self):
        old, new = b"a" * 40, b"b" * 40
        raw = b":100644 100755 " + old + b" " + new + b" M\0two\nlines\0"
        rows = graph.changes(lambda *args: raw, "A", "B")
        self.assertEqual(rows, {"two\nlines": {"before": ["100644", old.decode()],
                                             "after": ["100755", new.decode()], "decision": "pending"}})
        with self.assertRaisesRegex(release.Refusal, "invalid change"):
            graph.changes(lambda *args: raw + raw, "A", "B")
        with self.assertRaisesRegex(release.Refusal, "incomplete"):
            graph.changes(lambda *args: raw[:-1], "A", "B")

    def test_rejects_missing_or_modified_rollback_records(self):
        old = json.loads(DRAFT.read_bytes())["predecessor"]
        for files in ({}, {graph.PREFIX + "manifest.json": ["100644", "c" * 40]}):
            with self.subTest(files), self.assertRaisesRegex(release.Refusal, "preserve historical"):
                graph.historical_checks(lambda *args: b"{}", files, old, INVENTORY.read_bytes())
