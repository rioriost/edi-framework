"""Compare offline audit checkpoint issuance with the Lean closed-prefix model."""

import copy
import hashlib
import itertools
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "spec" / "lean"
sys.path.insert(0, str(ROOT / "labs" / "p3" / "audit" / "export"))

from checkpoint import issue
from export_batch import encode_batch
from reconcile_blob import verify_checkpoint

THEOREMS = (
    "issue_iff",
    "issued_exact_scope",
    "issued_exact_membership",
    "issued_batch_evidence",
    "issue_rejects_extended_prefix",
)
KEY = ("tenant_id", "agreement_id", "message_key", "event")
TARGET = {"account": "syntheticaudit", "ledgerId": "4267125fac7f4a9495f0d7b40cdc4435"}
STOCK = ("edi_tenant_a", "edi_tenant_b")
MANAGED = ("id-edi-horizondb-p3-audit-ddl-tenant-a", "id-edi-horizondb-p3-audit-ddl-tenant-b")
STAMP = "2000-02-29T23:59:59.123456Z"


def canonical(value):
    return (json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def key(row):
    return tuple(row[field] for field in KEY)


def source(message, *, tenant=STOCK[0], event="received", stamp=STAMP):
    return {
        "tenant_id": tenant, "agreement_id": "order-v1", "message_key": message, "event": event,
        "actor_role": tenant, "message_sha256": "a" * 64, "occurred_at": stamp,
    }


def fixture(groups, *, profile="stock", writer=True, target=TARGET):
    seal = {
        "schemaVersion": 1, "target": target.copy(), "profile": profile,
        "batchIds": sorted(groups), "sourceEvents": sum(map(len, groups.values())),
    }
    rows = [row for records in groups.values() for row in records]
    memberships = [{"batchId": bid, **{field: row[field] for field in KEY}}
                   for bid, records in groups.items() for row in records]
    publications = {}
    for bid, records in groups.items():
        batch = {"batchId": bid, "records": sorted(records, key=key)}
        publications[bid] = encode_batch(batch)[1] if writer else canonical(batch)
    observation = {
        "schemaVersion": 1, "targets": [target.copy()], "source": rows, "memberships": memberships,
        "batches": [{"batchId": bid, "recordsMatch": True, "verifiedSha256": sha256(raw)}
                    for bid, raw in publications.items()],
    }
    return seal, observation, publications


class LeanAuditCheckpointComparison(unittest.TestCase):
    def setUp(self):
        self.vectors = []

    def add(self, name, data, reason=None):
        seal, observation, publications = data
        actual = None
        with self.subTest(case=name):
            if reason is not None:
                with self.assertRaisesRegex(issue.IssuanceError, f"^{reason}$"):
                    issue.issue(seal, observation)
            else:
                raw, digest = issue.issue(seal, observation)
                self.assertEqual(digest, sha256(raw))
                account, ledger, entries = verify_checkpoint(raw, digest)
                self.assertEqual({"account": account, "ledgerId": ledger}, seal["target"])
                self.assertEqual(entries, {f"{ledger}/batch-{bid:019d}.json": (len(payload), sha256(payload))
                                           for bid, payload in publications.items()})
                self.assertEqual(raw, canonical({
                    "schemaVersion": 1, "target": seal["target"],
                    "batches": [{"batchId": bid, "size": len(publications[bid]), "sha256": sha256(publications[bid])}
                                for bid in seal["batchIds"]],
                }))
                actual = raw.decode("ascii")
        query = {"seal": seal, "observation": observation,
                 "digests": {raw.decode("ascii"): sha256(raw) for raw in publications.values()}}
        self.vectors.append((name, query, actual))

    def vectors_by_family(self):
        base = fixture({
            4: [source("same")],
            1: [source("same", tenant=STOCK[1]), source("same", event="rejected"), source("a-b"),
                source("same", event="applied"), source("a"), source("_"), source("A"), source("-")],
        })
        for directions in itertools.product((False, True), repeat=3):
            seal, observation, publications = base
            reordered = observation | {field: observation[field][::-1] if reverse else observation[field]
                                       for field, reverse in zip(("batches", "source", "memberships"), directions)}
            self.add(f"stable publication under observation order {directions}", (seal, reordered, publications))

        empty = fixture({})
        self.add("empty bound ledger", empty)
        self.add("managed profile", fixture({7: [source("b", tenant=MANAGED[1]), source("a", tenant=MANAGED[0])]},
                                            profile="managed-audit-ddl", writer=False))
        self.add("inclusive numeric and target boundaries", fixture(
            {1: [source("0", stamp="0001-01-01T00:00:00.000000Z")],
             2**63 - 1: [source("X" * 64, stamp="9999-12-31T23:59:59.999999Z")]},
            target={"account": "a" * 24, "ledgerId": "0" * 31 + "1"},
        ))
        self.add("full sealed prefix: 32 batches, 100 records each", fixture(
            {3 * bid: [source(f"m{bid}-{row:03}") for row in range(100)] for bid in range(1, 33)}
        ))
        self.add("too many batches", fixture({bid: [source(str(bid))] for bid in range(1, 34)}), "invalid_seal")
        self.add("too many in one batch with legal total", fixture(
            {1: [source(str(n)) for n in range(101)], 2: [source("other")]}, writer=False,
        ), "batch_size_mismatch")
        self.add("empty batch with legal total", fixture(
            {1: [], 2: [source("x"), source("y")]}, writer=False,
        ), "batch_size_mismatch")

        for name, changes in (
            ("version missing", {"schemaVersion": None}), ("boolean version", {"schemaVersion": True}),
            ("float version", {"schemaVersion": 1.0}), ("different version", {"schemaVersion": 2}),
            ("unexpected seal field", {"extra": "not needed"}), ("unrecognized profile", {"profile": "custom"}),
            ("unbound target", {"target": {}}), ("uppercase account", {"target": TARGET | {"account": "Abc"}}),
            ("short account", {"target": TARGET | {"account": "a1"}}),
            ("long account", {"target": TARGET | {"account": "a" * 25}}),
            ("zero ledger", {"target": TARGET | {"ledgerId": "0" * 32}}),
            ("uppercase ledger", {"target": TARGET | {"ledgerId": TARGET["ledgerId"].upper()}}),
            ("duplicate sealed IDs", {"batchIds": [1, 1]}), ("sealed IDs out of order", {"batchIds": [4, 1]}),
            ("boolean sealed ID", {"batchIds": [True, 4]}), ("float sealed ID", {"batchIds": [1.0, 4]}),
            ("zero sealed ID", {"batchIds": [0, 4]}), ("negative sealed ID", {"batchIds": [-1, 4]}),
            ("beyond SQL bigint", {"batchIds": [1, 2**63]}), ("negative source total", {"sourceEvents": -1}),
            ("too few sealed events", {"sourceEvents": 1}), ("too many sealed events", {"sourceEvents": 201}),
            ("boolean source total", {"sourceEvents": True}), ("float source total", {"sourceEvents": 9.0}),
        ):
            self.add(name, (base[0] | changes, *base[1:]), "invalid_seal")

        for name, changes, reason in (
            ("binding missing", {"targets": []}, "target_mismatch"),
            ("binding ambiguous", {"targets": [TARGET, TARGET]}, "target_mismatch"),
            ("binding substituted", {"targets": [TARGET | {"account": "syntheticother"}]}, "target_mismatch"),
            ("observation wrong version", {"schemaVersion": 2}, "invalid_observation"),
            ("observation boolean version", {"schemaVersion": True}, "invalid_observation"),
            ("observer overflow sentinel", {"error": "invalid_or_oversized_observation"}, "invalid_observation"),
            ("source not an array", {"source": {}}, "invalid_observation"),
            ("membership not an array", {"memberships": False}, "invalid_observation"),
            ("batch set incomplete", {"batches": base[1]["batches"][:-1]}, "batch_set_mismatch"),
            ("new batch beyond seal", {"batches": [*base[1]["batches"], base[1]["batches"][0] | {"batchId": 8}]},
             "batch_set_mismatch"),
            ("native count incomplete", {"source": base[1]["source"][:-1]}, "source_count_mismatch"),
            ("new native event beyond seal", {"source": [*base[1]["source"], source("late")]}, "source_count_mismatch"),
            ("fewer memberships", {"memberships": base[1]["memberships"][:-1]}, "source_count_mismatch"),
            ("new membership beyond seal", {"memberships": [*base[1]["memberships"], base[1]["memberships"][0]]},
             "source_count_mismatch"),
            ("same-count duplicate batch", {"batches": [base[1]["batches"][0]] * 2}, "batch_set_mismatch"),
            ("same-count duplicate source", {"source": [base[1]["source"][1], *base[1]["source"][1:]]},
             "duplicate_source"),
            ("same-count duplicate membership", {"memberships": [base[1]["memberships"][1], *base[1]["memberships"][1:]]},
             "duplicate_membership"),
        ):
            self.add(name, (base[0], base[1] | changes, base[2]), reason)
        self.add("empty prefix still needs binding", (empty[0], empty[1] | {"targets": []}, empty[2]), "target_mismatch")
        self.add("empty prefix cannot hide rows", (empty[0], empty[1] | {"source": [source("late")]}, empty[2]),
                 "source_count_mismatch")
        self.add("profile is part of the seal", (base[0] | {"profile": "managed-audit-ddl"}, *base[1:]), "invalid_source")

        for name, field, updates, reason in (
            ("same-count batch outside seal", "batches", {"batchId": 99}, "batch_set_mismatch"),
            ("pending batch", "batches", {"verifiedSha256": None}, "pending_batch"),
            ("malformed acknowledgement", "batches", {"verifiedSha256": "B" * 64}, "invalid_batch"),
            ("acknowledgement bytes differ", "batches", {"verifiedSha256": "b" * 64}, "verified_digest_mismatch"),
            ("unmatched SQL record array", "batches", {"recordsMatch": False}, "ledger_records_mismatch"),
            ("truthy non-Boolean SQL comparison", "batches", {"recordsMatch": 1}, "ledger_records_mismatch"),
            ("extra ledger record copy cannot substitute", "batches", {"records": []}, "invalid_batch"),
            ("observed boolean batch ID", "batches", {"batchId": True}, "invalid_batch"),
            ("observed float batch ID", "batches", {"batchId": 4.0}, "invalid_batch"),
            ("membership unknown key", "memberships", {"message_key": "substituted"}, "unexpected_membership"),
            ("membership outside seal", "memberships", {"batchId": 99}, "unexpected_membership"),
            ("membership boolean ID", "memberships", {"batchId": True}, "invalid_membership"),
            ("membership invalid event", "memberships", {"event": "queued"}, "invalid_membership"),
            ("membership extra writer data", "memberships", {"writer": "untrusted"}, "invalid_membership"),
            ("source extra field", "source", {"trace": "ignored?"}, "invalid_source"),
            ("noncanonical native timestamp", "source", {"occurred_at": "2000-02-29T00:00:00.000000+00:00"},
             "invalid_source"),
        ):
            observation = copy.deepcopy(base[1])
            observation[field][0].update(updates)
            self.add(name, (base[0], observation, base[2]), reason)

        for name, altered in (
            ("invalid Gregorian day", {"occurred_at": "1900-02-29T00:00:00.000000Z"}),
            ("leap second", {"occurred_at": "2000-02-29T23:59:60.000000Z"}),
            ("year zero", {"occurred_at": "0000-01-01T00:00:00.000000Z"}),
            ("actor role differs from tenant", {"actor_role": STOCK[1]}),
            ("noncanonical native digest", {"message_sha256": "A" * 64}),
            ("oversized native message key", {"message_key": "x" * 65}),
            ("non-ASCII native message key", {"message_key": "caf\u00e9"}),
            ("native agreement differs", {"agreement_id": "order-v2"}),
        ):
            self.add(name, fixture({1: [source("same") | altered]}, writer=False), "invalid_source")

        changed = fixture({4: [source("changed")], 1: [source("untouched")]})
        seal, original, publications = fixture({4: [source("previous")], 1: [source("untouched")]})
        self.add("same-count source substitution with stale stored digest",
                 (seal, changed[1] | {"batches": original["batches"]}, changed[2]), "verified_digest_mismatch")
        self.add("swapped memberships cannot reuse digest",
                 (seal, original | {"memberships": [m | {"batchId": 5 - m["batchId"]}
                                                     for m in original["memberships"]]},
                  fixture({4: [source("untouched")], 1: [source("previous")]})[2]), "verified_digest_mismatch")

    def test_offline_checkpoint_matches_lean(self):
        self.vectors_by_family()

        lean = os.environ.get("LEAN_BIN", "lean")
        version = subprocess.run([lean, "--version"], cwd=SPEC, text=True, capture_output=True,
                                 check=True, timeout=20)
        self.assertRegex(version.stdout, r"Lean \(version 4\.19\.0,")
        model = SPEC / "LocalAuditCheckpoint.lean"
        proofs = [f"LocalAuditCheckpoint.{name}" for name in THEOREMS]
        checked = subprocess.run(
            [lean, "-DwarningAsError=true", "--stdin"], cwd=SPEC, text=True, capture_output=True, timeout=90,
            input=model.read_text(encoding="utf-8") + "".join(f"\n#print axioms {name}\n" for name in proofs),
        )
        self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
        self.assertEqual(checked.stdout.splitlines(), [f"'{name}' does not depend on any axioms" for name in proofs])

        compared = subprocess.run(
            [lean, "--run", model.name], cwd=SPEC, text=True, capture_output=True, timeout=90,
            input="".join(canonical(query).decode("ascii") for _, query, _ in self.vectors),
        )
        self.assertEqual(compared.returncode, 0, compared.stderr + compared.stdout[:500])
        output = compared.stdout.splitlines()
        self.assertEqual(len(output), len(self.vectors))
        for (name, _, expected), answer in zip(self.vectors, output, strict=True):
            with self.subTest(case=name):
                self.assertEqual(json.loads(answer), expected)
        print(f"Lean/Python: {len(output)} matched audit checkpoint vectors.")


if __name__ == "__main__":
    unittest.main()
