"""Compare the Lean audit and release policies with the offline P3 verifiers."""

import hashlib
import io
import json
import os
import subprocess
import sys
import unittest
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "spec" / "lean"
P3 = ROOT / "labs" / "p3"
sys.path[:0] = [str(P3 / path) for path in ("audit", "audit/export", "audit-worm/scripts", "release")]

import probe as worm  # noqa: E402
import reconcile_blob  # noqa: E402
import verify_attested_release as combined  # noqa: E402
import verify_audit as audit  # noqa: E402
import verify_release as release  # noqa: E402

THEOREMS = (
    "audit_accepts_iff",
    "audit_aligned_same_count",
    "inventory_exact_membership_iff",
    "retention_elapsed_iff",
    "release_accepts_iff",
    "accepted_release_exact_target",
    "attested_accepts_iff",
    "attested_preview_binds_selection",
)
WRONG_SHA = "0" * 64


def canonical(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("ascii")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def record_manifest(records):
    return [{"sequence": r["sequence"], "record_sha256": sha(canonical(r))} for r in records]


def typed_sequence(row):
    return row["sequence"] if type(row["sequence"]) is int else None


def evidence_row(row):
    fields = {
        "actor": "actor_id",
        "tenant": "tenant_id",
        "trace": "trace_id",
        "message": "message_id",
        "mappingVersion": "mapping_version_id",
        "certificateVersion": "certificate_version_id",
        "acknowledgment": "ack_id",
        "approval": "approval_id",
        "messageDigest": "message_sha256",
        "oldState": "old_state",
        "newState": "new_state",
    }
    return {name: row[field] for name, field in fields.items()} | {
        "sequence": typed_sequence(row),
        "digest": sha(canonical(row)),
    }


def stage_plan():
    return {
        "sourceCommit": "1" * 40,
        "imageRepository": "edilab.azurecr.io/edi/app",
        "candidateDigest": "sha256:" + "2" * 64,
        "knownGoodDigest": "sha256:" + "3" * 64,
        "expandSha256": "4" * 64,
        "targets": {"dev": "a" * 64, "staging": "b" * 64, "production": "c" * 64},
    }


def release_case(environment="production", action="promote", *, plan_patch=None, request_patch=None):
    plan = stage_plan() | (plan_patch or {})
    target = plan["targets"]
    plan_sha = release.fingerprint(plan)
    stages = {
        "dev": (),
        "staging": ("dev",),
        "production": ("dev", "staging"),
    }[environment]
    promote = action == "promote"
    request = {
        "planSha256": plan_sha,
        "action": action,
        "environment": environment,
        "targetSha256": target[environment],
        "desiredDigest": plan["candidateDigest"] if promote else plan["knownGoodDigest"],
        "observedDigest": plan["knownGoodDigest"] if promote else plan["candidateDigest"],
        "observedRevision": "edi-app--previous",
        "observedExpandSha256": plan["expandSha256"],
        "candidateCompatible": promote,
        "knownGoodCompatible": True,
        "backfill": "verified" if promote else "failed",
        "workerFence": "verified",
        "previousStages": [
            {
                "environment": stage,
                "targetSha256": target[stage],
                "planSha256": plan_sha,
                "observedDigest": plan["candidateDigest"],
                "result": "verified",
            }
            for stage in stages
        ],
    } | (request_patch or {})
    return plan, approve(request)


def approve(request):
    return {"request": request, "approval": {"decision": "approved", "requestSha256": release.fingerprint(request)}}


def release_input(plan, evidence):
    request = evidence["request"]
    return {
        "plan": plan | {"planSha": release.fingerprint(plan)},
        "request": request | {"requestSha": release.fingerprint(request)},
        "approval": evidence["approval"],
    }


def blob(name, *, size=8, kind="BlockBlob", etag='"0x123A"'):
    return SimpleNamespace(name=name, size=size, blob_type=kind, etag=etag)


class LeanAuditEvidenceComparison(unittest.TestCase):
    def setUp(self):
        self.vectors = []

    def add(self, mode, name, input_data, actual, accepted):
        with self.subTest(mode=mode, setup=name):
            self.assertIs(bool(actual), accepted, actual)
        self.vectors.append((name, {"mode": mode, "input": input_data}, actual))

    def audit_vector(self, name, manifest, records, accepted, *, manifest_raw=None, evidence_raw=None):
        manifest_raw = canonical(manifest) if manifest_raw is None else manifest_raw
        evidence_raw = canonical(records) if evidence_raw is None else evidence_raw
        with patch.object(audit, "open", create=True,
                          side_effect=[io.BytesIO(manifest_raw), io.BytesIO(evidence_raw)]):
            try:
                audit.verify("synthetic-manifest", "synthetic-evidence")
                actual = True
            except audit.AuditError:
                actual = False
        self.add("audit", name, {
            "manifestBytes": len(manifest_raw),
            "evidenceBytes": len(evidence_raw),
            "manifest": [{"sequence": typed_sequence(r), "digest": r["record_sha256"]} for r in manifest],
            "evidence": [evidence_row(r) for r in records],
        }, actual, accepted)

    def audit_vectors(self):
        fixtures = P3 / "audit" / "fixtures"
        manifest = json.loads((fixtures / "manifest.json").read_bytes())
        records = json.loads((fixtures / "evidence.json").read_bytes())
        self.audit_vector("interleaved tenants", manifest, records, True)
        self.audit_vector("reformatted JSON", manifest, records, True,
                          evidence_raw=json.dumps(records, indent=4).encode("ascii"))
        self.audit_vector("one record", manifest[:1], records[:1], True)
        self.audit_vector("empty export", [], [], False)
        for name, changed in (
            ("gap", records[:1] + records[2:]),
            ("duplicate", records[:1] + records[:1] + records[2:]),
            ("reordered", records[1::-1] + records[2:]),
            ("missing tail", records[:-1]),
            ("unexpected tail", [*records, records[-1] | {"sequence": len(records) + 1}]),
            ("cross-tenant digest drift", [records[0] | {"tenant_id": records[1]["tenant_id"]}, *records[1:]]),
        ):
            self.audit_vector(name, manifest, changed, False)
        for name, field, invalid in (
            ("boolean sequence", "sequence", True),
            ("float sequence", "sequence", 1.0),
            ("zero sequence", "sequence", 0),
            ("negative sequence", "sequence", -1),
            ("uppercase UUID", "actor_id", "FFFFFFFF-FFFF-4FFF-8FFF-FFFFFFFFFFFF"),
            ("wrong UUID variant", "ack_id", "ffffffff-ffff-4fff-7fff-ffffffffffff"),
            ("wrong UUID version", "approval_id", "ffffffff-ffff-3fff-afff-ffffffffffff"),
            ("bad message digest", "message_sha256", "f" * 63 + "g"),
            ("unknown transition label", "new_state", "COMPLETED"),
        ):
            changed = [records[0] | {field: invalid}, *records[1:]]
            self.audit_vector(name, record_manifest(changed), changed, False)
        self.audit_vector("manifest gap", [manifest[0] | {"sequence": 2}, *manifest[1:]], records, False)
        self.audit_vector("noncanonical manifest digest",
                          [manifest[0] | {"record_sha256": "A" * 64}, *manifest[1:]], records, False)
        maximum = [records[0] | {"sequence": i} for i in range(1, audit.MAX_RECORDS + 2)]
        maximum_manifest = record_manifest(maximum)
        self.audit_vector("max record count", maximum_manifest[:-1], maximum[:-1], True)
        self.audit_vector("one record over count limit", maximum_manifest, maximum, False)
        exact = canonical(records).ljust(audit.MAX_INPUT_BYTES, b" ")
        self.audit_vector("at byte limit", manifest, records, True, evidence_raw=exact)
        self.audit_vector("evidence over byte limit", manifest, records, False, evidence_raw=exact + b" ")
        self.audit_vector("manifest over byte limit", manifest, records, False,
                          manifest_raw=canonical(manifest).ljust(audit.MAX_INPUT_BYTES + 1, b" "))

    def inventory_vectors(self):
        ledger = "4267125fac7f4a9495f0d7b40cdc4435"
        one = f"{ledger}/batch-0000000000000000001.json"
        four = f"{ledger}/batch-0000000000000000004.json"
        extra = f"{ledger}/batch-0000000000000000005.json"
        expected = {one: (8, WRONG_SHA), four: (16, WRONG_SHA)}
        first, last = blob(one), blob(four, size=16)
        maximum = reconcile_blob.MAX_BATCHES + 1
        for name, pages, accepted in (
            ("exact set", [[first, last]], True),
            ("order-independent paged list", [[last], [first]], True),
            ("max pages", [[first, last], *([[]] * (maximum - 1))], True),
            ("page over limit", [[first, last], *([[]] * maximum)], False),
            ("missing", [[first]], False),
            ("extra", [[first, last, blob(extra)]], False),
            ("duplicate across pages", [[first, last], [first]], False),
            ("wrong type", [[blob(one, kind="AppendBlob"), last]], False),
            ("wrong length", [[first, blob(four, size=8)]], False),
            ("unquoted ETag", [[blob(one, etag="0x1234"), last]], False),
            ("max ETag", [[blob(one, etag='"0x' + "F" * 32 + '"'), last]], True),
            ("long ETag", [[blob(one, etag='"0x' + "F" * 33 + '"'), last]], False),
            ("empty closed prefix", [], True),
        ):
            approved = {} if name == "empty closed prefix" else expected
            container = SimpleNamespace(
                list_blobs=lambda pages=pages, **_: SimpleNamespace(by_page=lambda: iter(pages))
            )
            try:
                reconcile_blob.inventory(container, ledger, approved)
                actual = True
            except (reconcile_blob.CheckpointMismatch, reconcile_blob.ObservationError):
                actual = False
            self.add("inventory", name, {
                "expected": [{"name": key, "bytes": size} for key, (size, _) in approved.items()],
                "pages": [
                    [{"name": b.name, "bytes": b.size, "blobType": b.blob_type, "etag": b.etag} for b in page]
                    for page in pages
                ],
            }, actual, accepted)

    def retention_vectors(self):
        created = datetime(2026, 1, 31, 23, 55, tzinfo=UTC)
        for offset, accepted in ((-1, False), (0, False), (86400, False), (86999, False), (87000, True), (87001, True)):
            now = created + timedelta(seconds=offset)
            with patch.object(worm, "datetime") as clock:
                clock.now.return_value = now
                actual = worm.retention_elapsed(format_datetime(created, usegmt=True))
            self.add("retention", f"offset {offset}", {
                "created": int(created.timestamp()),
                "now": int(now.timestamp()),
            }, actual, accepted)

    def release_vector(self, name, plan, evidence, accepted):
        try:
            actual = release.verify(plan, evidence)
        except release.GateError:
            actual = None
        self.add("release", name, release_input(plan, evidence), actual, accepted)

    def release_vectors(self):
        for env in ("dev", "staging", "production"):
            for action in ("promote", "rollback"):
                self.release_vector(f"{action} {env}", *release_case(env, action), True)
        self.release_vector("incomplete backfill is allowed on rollback",
                            *release_case(action="rollback", request_patch={"backfill": "incomplete"}), True)
        self.release_vector("unknown backfill refused on rollback",
                            *release_case(action="rollback", request_patch={"backfill": "unknown"}), False)
        baseline, evidence = release_case()
        request = evidence["request"]
        dev, staging = request["previousStages"]
        for name, fields in (
            ("target substitution", {"targetSha256": baseline["targets"]["staging"]}),
            ("unknown action", {"action": "apply"}),
            ("unknown environment", {"environment": "test"}),
            ("new image was already running", {"observedDigest": baseline["candidateDigest"]}),
            ("tag is not a candidate digest", {"desiredDigest": "latest"}),
            ("invalid revision", {"observedRevision": "-edi-app"}),
            ("too-long revision", {"observedRevision": "a" * 64}),
            ("unverified worker fence", {"workerFence": "unknown"}),
            ("expand mismatch", {"observedExpandSha256": WRONG_SHA}),
            ("rollback safety lost", {"knownGoodCompatible": False}),
            ("unsafe promotion", {"candidateCompatible": False}),
            ("failed promotion backfill", {"backfill": "failed"}),
            ("missing prior stage", {"previousStages": [dev]}),
            ("extra prior stage", {"previousStages": [dev, staging, staging]}),
            ("prior stage reordering", {"previousStages": [staging, dev]}),
            ("prior stage plan", {"previousStages": [dev, staging | {"planSha256": WRONG_SHA}]}),
            ("prior stage target", {"previousStages": [dev, staging | {"targetSha256": dev["targetSha256"]}]}),
            ("prior stage observed digest", {"previousStages": [dev, staging | {"observedDigest": WRONG_SHA}]}),
            ("prior stage result", {"previousStages": [dev, staging | {"result": "failed"}]}),
        ):
            self.release_vector(name, baseline, approve(request | fields), False)
        self.release_vector("max revision length", baseline, approve(request | {"observedRevision": "r" + "-" * 62}), True)
        self.release_vector("unpinned plan", baseline | {"sourceCommit": "9" * 40}, evidence, False)
        self.release_vector("request altered after approval", baseline,
                            evidence | {"request": request | {"observedRevision": "another-revision"}}, False)
        self.release_vector("approval denied", baseline,
                            evidence | {"approval": evidence["approval"] | {"decision": "denied"}}, False)
        prefix = "edilab.azurecr.io/"
        for name, fields, accepted in (
            ("aliased targets", {"targets": baseline["targets"] | {"production": baseline["targets"]["staging"]}}, False),
            ("target is not a SHA-256", {"targets": baseline["targets"] | {"production": "mutable"}}, False),
            ("malformed source pin", {"sourceCommit": "A" * 40}, False),
            ("same candidate and known-good digest", {"candidateDigest": baseline["knownGoodDigest"]}, False),
            ("candidate digest is uppercase", {"candidateDigest": "sha256:" + "F" * 64}, False),
            ("invalid migration pin", {"expandSha256": "1" * 63}, False),
            ("registry account too short", {"imageRepository": "abcd.azurecr.io/edi"}, False),
            ("registry account too long", {"imageRepository": "a" * 51 + ".azurecr.io/edi"}, False),
            ("non-ACR registry", {"imageRepository": "edilab.azurecr.example/edi"}, False),
            ("repository repeated separator", {"imageRepository": prefix + "app--x"}, False),
            ("repository empty segment", {"imageRepository": prefix + "edi//app"}, False),
            ("repository simple delimiters", {"imageRepository": prefix + "edi.app/v1_app-edge"}, True),
            ("max repository bytes", {"imageRepository": prefix.ljust(255, "a")}, True),
            ("too many repository bytes", {"imageRepository": prefix.ljust(256, "a")}, False),
        ):
            self.release_vector(name, *release_case(plan_patch=fields), accepted)

    def attested_vector(self, name, plan, evidence, accepted, *, pin_patch=None, expected_hash=None,
                        intake_succeeded=True, calls=0):
        pins = {
            "planSha256": release.fingerprint(plan),
            "requestSha256": evidence["approval"]["requestSha256"],
            "repository": "example/edi",
            "repositoryId": "123456789",
            "workflow": ".github/workflows/release.yml",
            "releaseRef": "refs/tags/v1.2.3",
            "releaseCommit": plan["sourceCommit"],
            "trustedRootSha256": "f" * 64,
        } | (pin_patch or {})
        raw = {"plan": canonical(plan), "evidence": canonical(evidence), "pins": json.dumps(pins).encode("ascii")}
        pins_sha = sha(raw["pins"])
        expected_hash = pins_sha if expected_hash is None else expected_hash
        args = SimpleNamespace(plan="plan", evidence="evidence", approved_pins="pins", approved_pins_sha256=expected_hash,
                               manifest="manifest", trusted_root="root", provenance_bundle="provenance", sbom_bundle="sbom")
        result = {"result": "attestations-verified"}
        fail = None if intake_succeeded else combined.intake.IntakeError("synthetic verification failure")
        with (
            patch.object(combined.intake, "read_local", side_effect=lambda path, *_: raw[path]),
            patch.object(combined.intake, "verify", return_value=result, side_effect=fail) as intake,
        ):
            try:
                report = combined.verify(args)
            except (release.GateError, combined.intake.IntakeError):
                actual = None
            else:
                self.assertEqual(report.pop("result"), "attested-release-preview")
                self.assertEqual(report.pop("attestations"), result)
                observed = intake.call_args.args[0]
                actual = report | {"selection": {
                    "imageRepository": observed.image_repository,
                    "digest": observed.digest,
                    "repository": observed.repository,
                    "repositoryId": observed.repository_id,
                    "workflow": observed.workflow,
                    "releaseRef": observed.release_ref,
                    "releaseCommit": observed.release_commit,
                    "trustedRootSha256": observed.root_sha256,
                }}
        with self.subTest(verification_order=name):
            self.assertEqual(intake.call_count, calls)
        self.add("attested", name, {
            "release": release_input(plan, evidence), "pins": pins,
            "expectedPinsSha": expected_hash, "actualPinsSha": pins_sha, "intakeSucceeded": intake_succeeded,
        }, actual, accepted)

    def attested_vectors(self):
        plan, evidence = release_case()
        self.attested_vector("promote pinned candidate", plan, evidence, True, calls=1)
        self.attested_vector("roll back with independent signer", *release_case(action="rollback"), True,
                             pin_patch={"releaseCommit": "9" * 40, "releaseRef": "refs/tags/v1.1.0"}, calls=1)
        self.attested_vector("candidate signer mismatch", plan, evidence, False, pin_patch={"releaseCommit": "9" * 40})
        self.attested_vector("raw pins hash mismatch", plan, evidence, False, expected_hash=WRONG_SHA)
        self.attested_vector("malformed pins hash", plan, evidence, False, expected_hash="F" * 64)
        self.attested_vector("plan approval not independently pinned", plan, evidence, False,
                             pin_patch={"planSha256": WRONG_SHA})
        reapproved = approve(evidence["request"] | {"observedRevision": "substituted"})
        self.attested_vector("reapproved request does not match independent pins", plan, reapproved, False,
                             pin_patch={"requestSha256": evidence["approval"]["requestSha256"]})
        self.attested_vector("matching pins cannot authorize an unsafe release",
                             *release_case(request_patch={"knownGoodCompatible": False}), False)
        self.attested_vector("attestation boundary fails closed", plan, evidence, False, intake_succeeded=False, calls=1)

    def test_offline_verifiers_match_lean(self):
        self.audit_vectors()
        self.inventory_vectors()
        self.retention_vectors()
        self.release_vectors()
        self.attested_vectors()

        lean = os.environ.get("LEAN_BIN", "lean")
        version = subprocess.run([lean, "--version"], cwd=SPEC, text=True, capture_output=True,
                                 check=True, timeout=20)
        self.assertRegex(version.stdout, r"Lean \(version 4\.19\.0,")
        model = SPEC / "LocalAuditEvidence.lean"
        proofs = [f"LocalAuditEvidence.{name}" for name in THEOREMS]
        checked = subprocess.run(
            [lean, "-DwarningAsError=true", "--stdin"], cwd=SPEC, text=True, capture_output=True, timeout=90,
            input=model.read_text(encoding="utf-8") + "".join(f"\n#print axioms {name}\n" for name in proofs),
        )
        self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
        self.assertEqual(checked.stdout.splitlines(), [f"'{name}' does not depend on any axioms" for name in proofs])

        compared = subprocess.run(
            [lean, "--run", model.name], cwd=SPEC, text=True, capture_output=True, timeout=90,
            input="".join(f"{canonical(query).decode('ascii')}\n" for _, query, _ in self.vectors),
        )
        self.assertEqual(compared.returncode, 0, compared.stderr + compared.stdout[:500])
        output = compared.stdout.splitlines()
        self.assertEqual(len(output), len(self.vectors))
        for (name, query, expected), answer in zip(self.vectors, output, strict=True):
            with self.subTest(mode=query["mode"], case=name):
                self.assertEqual(json.loads(answer), expected)
        print(f"Lean/Python: {len(output)} matched audit evidence vectors.")


if __name__ == "__main__":
    unittest.main()
