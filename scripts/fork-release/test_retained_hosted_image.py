"""Real image CLI bridge with synthetic hosted crypto-owner/native transports."""
from datetime import datetime, timezone
import json
import os
import unittest

import test_hosted_image_binding as fixtures


class RetainedHostedImageTests(unittest.TestCase):
    git = fixtures.StaticDiagnosticTests.git
    digest = staticmethod(fixtures.StaticDiagnosticTests.digest)
    inputs = fixtures.StaticDiagnosticTests.inputs
    private_json = staticmethod(fixtures.RetainedGcpQualificationTests.private_json)

    def set_privacy(self, **changes):
        fixtures.RetainedGcpQualificationTests.set_privacy(self, **changes)
        self.plan["schema"] = "openclaw.retained-hosted-qualification.v1"
        self.private_json(self.plan_path, self.plan)

    def run_owner(self, command="qualify-retained-hosted", plan=None, output=None):
        if command == "qualify-retained-hosted":
            self.env["RETAINED_OUTPUT"] = str(output or self.output)
        return fixtures.RetainedGcpQualificationTests.run_owner(self, command, plan, output)

    def setUp(self):
        fixtures.RetainedGcpQualificationTests.setUp(self)
        self.producer = {"workflowSha": "c" * 40, "runId": "42", "attempt": "1"}
        self.private_json(self.resources, {"schema":"openclaw.hosted-resources.v1","status":"passed",
            "sourceSha":self.sha,"toolingSha":self.producer["workflowSha"],
            "indexDigest":self.resource["indexDigest"],"violations":[]})
        self.hosted_plan = self.state / "hosted-origin-plan.json"
        nested = {key:str(value) for key,value in (("manifestPath",self.manifest),("inventoryPath",self.inventory),
            ("sourceDir",self.source),("ociDir",self.oci),("resourcesPath",self.resources))}
        nested.update(workflowSha=self.producer["workflowSha"],runId="42",attempt="1",inspectionToolingSha=self.tooling,
            archiveSha256="1"*64,originSha256="2"*64,resourcesSha256=self.digest(self.resources),
            buildMetadataSha256="3"*64,indexDigest=self.resource["indexDigest"],builtAt="2026-10-23T10:00:00Z")
        self.private_json(self.hosted_plan,nested)
        self.base={"schema":"openclaw.retained-hosted-input.v1",
            **{key:nested[key] for key in ("manifestPath","inventoryPath","sourceDir","ociDir","inspectionToolingSha")},
            "hostedPlanPath":str(self.hosted_plan),"hostedPlanSha256":self.digest(self.hosted_plan),"smokeTransport":"loaded"}
        self.private_json(self.base_path,self.base)
        self.capture={"schema":"openclaw.retained-hosted-build-context.v1","status":"captured",
            "originAuthenticated":True,"qualified":False,"nativeExecuted":False,"productionAuthorized":False,
            "repository":"fr-meyer/openclaw","sourceSha":self.sha,"sourceTree":self.tree,"producer":self.producer,
            "manifestSha256":self.digest(self.manifest),"inventorySha256":self.digest(self.inventory),
            "indexDigest":nested["indexDigest"],"builtAt":nested["builtAt"],"buildMetadataSha256":nested["buildMetadataSha256"],
            "custodySha256":nested["originSha256"],"resourcesSha256":nested["resourcesSha256"],
            "resourceAssessment":"passed","archiveSha256":nested["archiveSha256"],"ociClosureSha256":"4"*64,
            "planSha256":self.digest(self.hosted_plan),"inspectionToolingSha":self.tooling,
            "capturedAt":datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "attestationVerificationSha256":"5"*64,"apiCanonicalSha256":"6"*64}
        self.capture_path=self.state/"synthetic-crypto-owner.json"
        self.private_json(self.capture_path,self.capture)
        self.authority_log=self.state/"authority-calls.jsonl"
        preload=self.preload.read_text()
        needle="  if (command !== 'docker' && command !== 'skopeo') {"
        self.assertIn(needle,preload)
        preload=preload.replace(needle,r"""
  if (command === 'python3' && args[0].endsWith('/hosted_image_context.py')) {
    fs.appendFileSync(process.env.HOSTED_AUTHORITY_LOG, JSON.stringify(args) + '\n');
    if (process.env.HOSTED_AUTHORITY_FAIL === 'yes') throw new Error('synthetic signature verification refused');
    const value = fs.readFileSync(process.env.HOSTED_CAPTURE,'utf8');
    fs.writeFileSync(args[args.indexOf('--output')+1],value,{flag:'wx',mode:0o600});
    return value;
  }
"""+needle)
        self.preload.write_text(preload)
        self.env.update(HOSTED_CAPTURE=str(self.capture_path),HOSTED_AUTHORITY_LOG=str(self.authority_log),
                        RETAINED_INSPECT_DIGEST=nested["indexDigest"])
        self.set_privacy()

    def test_hosted_origin_capture_works_without_github_workflow_env_or_native(self):
        self.assertFalse(any(key.startswith("GITHUB_") for key in self.env))
        result, capture = self.run_owner(
            "capture-retained-hosted-origin", self.base_path, self.state / "captured.json",
        )
        self.assertEqual(result.returncode, 0, capture)
        self.assertEqual(capture["producer"], self.producer)
        self.assertNotIn("kind", capture["producer"])
        self.assertEqual(capture["hostedPlanSha256"], self.digest(self.hosted_plan))
        self.assertTrue(capture["originAuthenticated"])
        self.assertFalse(capture["qualified"])
        self.assertFalse(capture["nativeExecuted"])
        self.assertFalse(capture["productionAuthorized"])
        self.assertFalse(self.native_log.exists())

    def use_historical_authentication(self):
        custody = self.state / "synthetic-custody.json"
        self.private_json(custody, {"synthetic": "transport fixture; Python owner validates real custody"})
        self.base.update(authenticationCustodyPath=str(custody), authenticationCustodySha256=self.digest(custody))
        self.private_json(self.base_path, self.base); self.set_privacy()
        self.capture.update(authenticationMethod="historical_verified_capture_reuse",
            authenticationCustodySha256=self.digest(custody), originalCaptureSha256="7"*64,
            originalPlanSha256="8"*64, originalInspectionToolingSha="9"*40,
            originalCapturedAt=self.capture["capturedAt"], nativeAttestationVerificationPerformed=False,
            canonicalApiFetched=False)
        self.private_json(self.capture_path, self.capture)

    def test_explicit_historical_authentication_keeps_custody_in_capture(self):
        self.use_historical_authentication()
        result, value = self.run_owner(
            "capture-retained-hosted-origin", self.base_path, self.state / "reused.json",
        )
        self.assertEqual(result.returncode, 0, value)
        self.assertEqual(value["authenticationMethod"], "historical_verified_capture_reuse")
        self.assertFalse(value["qualified"])
        self.assertFalse(value["nativeExecuted"])
        requests = [json.loads(line) for line in self.authority_log.read_text().splitlines()]
        self.assertTrue(requests)
        for args in requests:
            self.assertEqual(args[1], "reuse")
            self.assertEqual(
                args[args.index("--custody-sha256") + 1],
                self.base["authenticationCustodySha256"],
            )
        self.assertFalse(self.native_log.exists())

    def test_new_hosted_qualification_is_held_before_origin_authentication(self):
        fixtures.RetainedGcpQualificationTests.assert_native_hold(self, "hosted")
        fixtures.RetainedGcpQualificationTests.assert_native_hold(
            self, "hosted", plan=self.state / "missing-plan.json",
            output=self.state / "must-not-be-created",
        )
        self.assertFalse(self.authority_log.exists())

    def test_hosted_input_is_refused_by_gcp_origin_capture(self):
        target = self.state / "wrong-origin.json"
        result, report = self.run_owner("capture-retained-gcp-origin", self.base_path, target)
        self.assertEqual(result.returncode, 1, report)
        self.assertFalse(report["qualified"])
        self.assertFalse(target.exists())
        self.assertFalse(self.authority_log.exists())
        self.assertFalse(self.native_log.exists())

    def test_crypto_failure_or_changed_archive_pin_blocks_before_native(self):
        for index,change in enumerate(({"originAuthenticated":False},{"archiveSha256":"f"*64})):
            with self.subTest(change=change):
                self.private_json(self.capture_path,{**self.capture,**change})
                target = self.state / f"refused-{index}.json"
                result, report = self.run_owner("capture-retained-hosted-origin", self.base_path, target)
                self.assertEqual(result.returncode, 1, report)
                self.assertFalse(report["qualified"])
                self.assertFalse(target.exists())
                self.assertFalse(self.native_log.exists())
                self.assertTrue(self.authority_log.exists())

    def test_stale_review_diff_is_rejected_before_origin_authority_or_native(self):
        manifest=json.loads(self.manifest.read_text())
        manifest["review"]={"prNumber":26,"baseSha":manifest["source"]["baseCommit"],"changedDiffSha256":"0"*64}
        self.private_json(self.manifest,manifest)
        inventory=json.loads(self.inventory.read_text());inventory["manifestSha256"]=self.digest(self.manifest)
        self.private_json(self.inventory,inventory)
        self.capture.update(manifestSha256=self.digest(self.manifest),inventorySha256=self.digest(self.inventory))
        self.private_json(self.capture_path,self.capture)
        target = self.state / "stale-review-capture.json"
        result, report = self.run_owner("capture-retained-hosted-origin", self.base_path, target)
        self.assertEqual(result.returncode, 1, report)
        self.assertFalse(target.exists())
        self.assertFalse(report["qualified"])
        self.assertFalse(self.authority_log.exists())
        self.assertFalse(self.native_log.exists())

    # The original simulated new qualification cases are archived separately.
    # Active historical verification uses preexisting evidence without qualify.


if __name__=="__main__":unittest.main()
