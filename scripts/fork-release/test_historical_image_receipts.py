"""Historical-only CLI smoke for two in-memory-origin, synthetic custody bundles.

No seal/qualify entry point is used. The existing fixtures supply inert source,
OCI, runtime facts, and hosted authority; no provider or container is contacted.
"""
import hashlib
import json
import subprocess
import unittest

from hosted_export import RetainedClosure
import test_hosted_image_binding as fixtures
import test_retained_hosted_image as hosted_fixtures


def compact_digest(value):
    return hashlib.sha256(json.dumps(value, separators=(",", ":")).encode()).hexdigest()


class HistoricalRetainedImageTests(unittest.TestCase):
    def verify_fixture(self, kind, fixture_class):
        f = fixture_class()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.env["RETAINED_NATIVE_FAIL"] = "yes"
        captured_path = f.state / "historical-origin-capture.json"
        result, captured = f.run_owner(f"capture-retained-{kind}-origin", f.base_path, captured_path)
        self.assertEqual(result.returncode, 0, captured)
        self.assertEqual(captured["status"], "captured")
        if kind == "hosted":
            auth = {"hostedPlanSha256": f.plan["hostedPlanSha256"],
                    "hostedAuthenticationSha256": f.digest(captured_path),
                    "originalToolingSha": captured["producer"]["workflowSha"]}
            captured_path.rename(f.output / "hosted-authentication.json")
        else:
            auth = {"originalExecutionSha256": f.plan["executionSha256"],
                    "originalToolingSha": f.plan["originalToolingSha"]}

        def put(name, value):
            path = f.output / name
            f.private_json(path, value)
            return f.digest(path)

        scan = json.loads(f.privacy.read_text())
        identity = {key: captured[key] for key in (
            "repository", "sourceSha", "sourceTree", "manifestSha256", "inventorySha256",
            "architecture", "version", "builtAt", "indexDigest", "producer",
        )}
        identity.update(imageDigest=scan["imageDigest"], configDigest=scan["configDigest"])
        if kind == "hosted":
            identity["buildContext"] = {"kind": "git",
                "repository": f"https://github.com/{identity['repository']}",
                "sourceSha": f.sha}
        origin_hash = put("origin.json", {"schema": "openclaw.fork-release-build-origin.v1", **identity})
        at = f.resource["checkedAt"]
        # Generate the actual static report through the supported CLI, not a stub.
        process = subprocess.run([
            "node", str(fixtures.ROOT / "scripts/fork-release/image.mjs"), "inspect-layout",
            str(f.manifest), str(f.inventory), str(f.source), str(f.oci),
            str(f.output / "origin.json"), str(f.privacy), f.tooling, at,
            str(f.output / "static.json"),
        ], cwd=fixtures.ROOT, env=f.env, capture_output=True, text=True, timeout=20)
        report = json.loads(process.stdout)
        self.assertEqual(process.returncode, 0, report)
        self.assertTrue(report["staticOnly"])
        self.assertFalse(report["nativeExecuted"])

        native_proof = json.loads(f.proof.read_text())
        producer = identity["producer"]
        artifact_id = (f"gcp-{producer['operationId']}" if kind == "gcp" else producer["runId"])
        native = {
            "schema": "openclaw.fork-release-image.v2", **identity,
            "selectedExtensions": "codex,workboard", "bundledCodexVersion": "0.160.0",
            "artifactName": f"fork-release-{f.sha}-{artifact_id}-{producer['attempt']}",
            "pluginPayload": native_proof["plugins"], "runtimeQualification": {
                **native_proof["runtime"], **{key: identity[key] for key in (
                    "sourceSha", "imageDigest", "configDigest")},
            },
        }
        facts_hash = put("native.json", {"schema": "openclaw.retained-native-facts.v1",
            "promotable": False, "productionAuthorized": False, "imageReceipt": native})
        qualification = "a" * 32
        transport = f.plan.get("smokeTransport", "skopeo")
        index = identity["indexDigest"]
        resource = f.plan["resourceAdmissionSha256"]
        checks = [{"boundary": boundary, "checkedAt": at, "resourceAdmissionSha256": resource,
                   "refreshSequence": 0} for boundary in ("import", "workspace", "plugins")]
        refreshed = []
        attempt_hash = put("native-attempt.json", {
            "schema": "openclaw.retained-native-attempt.v1", "sourceSha": f.sha, "indexDigest": index,
            "inspectionToolingSha": f.tooling, "qualificationId": qualification, "startedAt": at,
        })
        execution_hash = put("native-execution.json", {
            "schema": "openclaw.fork-release-native-execution.v1", "status": "passed",
            "nativeExecuted": True, **{key: identity[key] for key in (
                "sourceSha", "sourceTree", "indexDigest", "imageDigest", "configDigest")},
            "originalBuildSha256": origin_hash, "nativeReceiptSha256": facts_hash,
            "verifierToolingSha": f.tooling, "smokeTransport": transport,
            "qualificationId": qualification, "resourceAdmissionSha256": resource,
            "resourceEvidenceSha256": compact_digest({"checks": checks, "refreshes": refreshed}),
            "performedAt": at,
        })
        member = (compact_digest({"comparisons": scan["publicMemberComparisons"],
                                 "qualification": scan["publicMemberQualification"]})
                  if "publicMemberQualification" in scan else None)
        common = {**auth, "inspectionToolingSha": f.tooling, "originSha256": origin_hash,
                  "privacySha256": f.plan["privacySha256"],
                  "staticSha256": f.digest(f.output / "static.json"),
                  "qualifiedMemberReportSha256": member,
                  "ociClosureSha256": RetainedClosure(f.oci, index, f.sha, f.tooling).closure_digest(),
                  "nativeReceiptSha256": facts_hash, "nativeExecutionSha256": execution_hash}
        admission_hash = put("admission.json", {
            "schema": f"openclaw.retained-{kind}-admission.v1", "status": "passed",
            "productionAuthorized": False, **common,
            "originalResourcesSha256": f.plan["originalResourcesSha256"],
            "smokeTransport": transport, "resourceAdmissionSha256": resource,
            "qualificationId": qualification, "resourceChecks": checks,
            "resourceRefreshes": refreshed, "startedAt": at, "completedAt": at,
            "nativeAttemptSha256": attempt_hash,
        })
        receipt = f.output / "receipt.json"
        put(receipt.name, {**native, "reinspection": {
            "schema": f"openclaw.retained-{kind}-qualification.v1", **common,
            "admissionSha256": admission_hash, "performedAt": at,
        }})

        # Historical verification must not demand fresh resource admission.
        f.env["RETAINED_CLOCK_OFFSET_MS"] = "600000"
        def snapshot():
            custody = (f.base_path, f.plan_path, f.privacy, f.resource_path, f.resources,
                       f.manifest, f.inventory)
            return {
                str(path.relative_to(f.root)): (f.digest(path), path.stat().st_mode)
                for path in (*custody, *f.output.rglob("*"), *f.oci.rglob("*"))
                if path.is_file()
            }

        def verify():
            before = snapshot()
            result = f.run_owner(f"verify-retained-{kind}", output=receipt)
            self.assertEqual(snapshot(), before, "verification changed its historical inputs")
            self.assertFalse(f.native_log.exists())
            return result

        def check_refusal():
            result, report = verify()
            self.assertEqual(result.returncode, 1, report)
            self.assertEqual(report["status"], "failed")
            self.assertFalse(report["productionAuthorized"])

        def damage(path, replacement):
            original = path.read_bytes() if path.exists() else None
            original_mode = path.stat().st_mode if original is not None else None
            if replacement is None:
                path.unlink()
            else:
                path.write_bytes(replacement)
            try:
                check_refusal()
            finally:
                if original is None:
                    path.unlink()
                else:
                    path.write_bytes(original)
                    path.chmod(original_mode & 0o7777)

        result, report = verify()
        self.assertEqual(result.returncode, 0, report)
        self.assertEqual(report["schema"], f"openclaw.retained-{kind}-verification.v1")
        self.assertEqual(report["imageReceiptSha256"], f.digest(receipt))
        self.assertEqual(report["originalToolingSha"], auth["originalToolingSha"])
        self.assertFalse(report["productionAuthorized"])
        archived = snapshot()
        for damaged in (receipt, f.output / "origin.json"):
            with self.subTest(damaged_receipt=damaged.name):
                value = json.loads(damaged.read_bytes())
                value["imageDigest"] = "sha256:" + "0" * 64
                damage(damaged, json.dumps(value).encode())
        for name in ("admission.json", "native-attempt.json", "native-execution.json",
                     "native.json", "static.json"):
            with self.subTest(changed_evidence=name):
                damage(f.output / name, b"{}")
        with self.subTest(missing_commit_record="admission.json"):
            damage(f.output / "admission.json", None)
        for name in ("unexpected-file", "blobs/sha256/" + "f" * 64):
            with self.subTest(unbound_oci_file=name):
                path = f.oci / name
                self.assertFalse(path.exists())
                damage(path, b"unexpected")
        for name in ("index.json", "oci-layout"):
            with self.subTest(unbound_oci_root_metadata=name):
                path = f.oci / name
                value = json.loads(path.read_bytes())
                value["unboundMetadata"] = "public changed metadata"
                damage(path, json.dumps(value).encode())
        self.assertEqual(snapshot(), archived, "negative fixtures must restore the archive")
        result, report = verify()
        self.assertEqual(result.returncode, 0, report)
        self.assertFalse(report["productionAuthorized"])

    def test_gcp_receipt(self):
        self.verify_fixture("gcp", fixtures.RetainedGcpQualificationTests)

    def test_hosted_receipt(self):
        self.verify_fixture("hosted", hosted_fixtures.RetainedHostedImageTests)
