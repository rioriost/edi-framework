"""Compare the Lean P3 audit notice decisions with the offline Python implementations."""

import base64
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import unittest
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "spec" / "lean"
sys.path.insert(0, str(ROOT / "labs" / "p3" / "audit"))

import evaluate_reconciliation as reconciliation  # noqa: E402
import oncall_ack as ack  # noqa: E402
import receive_local_reconciliation_notices as receiver  # noqa: E402
import stage_local_reconciliation as staging  # noqa: E402
import transfer_reconciliation_notices as transfer  # noqa: E402
from blob_reconciliation_notices import monitor_binding, notice_blob_target  # noqa: E402

THEOREMS = (
    "reconciliation_observation_admitted_iff",
    "reconciliation_anomaly_alert_iff",
    "reconciliation_backlog_alert_iff",
    "reconciliation_healthy_iff",
    "stage_repeated_alert_preserves_identity",
    "settle_replay_preserves_receipt",
    "settle_conflicting_content_rejected",
    "settle_fresh_stores_exact_receipt",
    "monitor_receipt_binding_iff",
    "sql_receipt_binding_iff",
    "verified_ack_requires_exact_receipt",
)
BASE = datetime(2026, 12, 1, tzinfo=UTC)
SECOND = 1_000_000
FRESHNESS = 300 * SECOND
BEGIN, EXPIRES = 0, 60 * SECOND
RECEIVED, ACKNOWLEDGED, OBSERVED = (n * SECOND for n in (5, 10, 20))
ALERT, BACKLOG, COLLECTOR = "reconciliation_anomaly", "backlog_age_exceeded", "collector_unavailable"
NAMESPACE, OTHER_NAMESPACE = "fixture-audit.servicebus.windows.net", "other-fixture.servicebus.windows.net"
TARGET = {"account": "stp3noticefixture000000", "ledgerId": "4" * 32, "privateIp": "10.76.16.4"}
COUNTER_FIELDS = {
    "source": "sourceEvents",
    "unassigned": "unassignedEvents",
    "pending": "pendingEvents",
    "verified": "verifiedEvents",
    "inconsistent": "inconsistentEvents",
    "orphaned": "orphanedAssignments",
    "inconsistentBatches": "inconsistentBatches",
}


def id_for(n):
    return str(UUID(int=n, version=4))


NOTICE, OTHER_NOTICE, MONITOR, SIGNER, QUEUE, RUN_ID = (id_for(n) for n in range(1, 7))
# Structurally valid synthetic key bytes; the independent signature interface is stubbed.
PUBLIC_KEY = "ssh-ed25519 " + base64.b64encode(ack.ED25519_PREFIX + bytes(range(32))).decode("ascii")


def instant(offset):
    return BASE + timedelta(microseconds=offset)


def timestamp(offset, *, precision="microseconds"):
    return instant(offset).isoformat(timespec=precision).replace("+00:00", "Z")


def offset(stamp):
    if stamp is None:
        return None
    delta = datetime.fromisoformat(stamp) - BASE
    return (delta.days * 86400 + delta.seconds) * SECOND + delta.microseconds


def encoded(body):
    return (json.dumps(body, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def receipt(notice_id=NOTICE, reason=BACKLOG, received=RECEIVED):
    return {"id": notice_id, "reason": reason, "receivedAt": received}


def read_table(path, name, query):
    if not path.exists():
        return []
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        if db.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?", (name,)).fetchone():
            return db.execute(query).fetchall()
    return []


class LeanAuditNoticesComparison(unittest.TestCase):
    def setUp(self):
        self.vectors = []
        self.work = ROOT / f".lean-audit-notices-{uuid4().hex}"
        self.work.mkdir(mode=0o700)
        self.addCleanup(shutil.rmtree, self.work)
        if os.getuid() == 0:
            # Root is deliberately inadmissible to the lab CLI. Test the decision functions
            # using the same disposable SQLite paths; filesystem admission is not modeled.
            def fixture_state(directory, filename):
                path = directory / filename
                path.touch(mode=0o600, exist_ok=True)
                return path

            def fixture_existing(directory, _reason, filename):
                path = directory / filename
                return path if path.exists() and path.stat().st_size else None

            self.enterContext(patch.object(transfer, "state_path", fixture_state))
            self.enterContext(patch.object(receiver, "state_path", fixture_state))
            self.enterContext(patch.object(ack, "existing_state_path", fixture_existing))

    def result(self, f, *args, **kwargs):
        try:
            return f(*args, **kwargs)
        except reconciliation.InvalidInput as exc:
            return str(exc)

    def vector(self, mode, name, payload, actual):
        self.vectors.append((name, {"mode": mode, "input": payload}, actual))

    def evaluation_vectors(self):
        backlog = {"source": 1, "pending": 1}
        cases = (
            ("healthy with no events", {}, {}, "within_limits"),
            ("verified count at bigint maximum", {"source": 2**63 - 1, "verified": 2**63 - 1}, {}, "within_limits"),
            ("version rejects anomaly", {"orphaned": 1}, {"version": 2}, "invalid_schema_version"),
            ("negative state count", {"pending": -1}, {}, "invalid_counts"),
            ("positive count above bigint maximum", {"orphaned": 2**63}, {}, "invalid_counts"),
            ("state sum does not match source", {"inconsistent": 1}, {}, "mismatched_totals"),
            ("backlog requires timestamp", backlog, {}, "invalid_backlog_time"),
            ("verified events forbid backlog timestamp", {"source": 1, "verified": 1},
             {"oldest": 0}, "invalid_backlog_time"),
            ("observation from the future", {"orphaned": 1}, {"observedAt": 1}, "future_observation"),
            ("observation exactly five minutes old", {}, {"observedAt": -FRESHNESS}, "within_limits"),
            ("observation one microsecond stale", {"orphaned": 1},
             {"observedAt": -FRESHNESS - 1}, "stale_observation"),
            ("oldest timestamp after observation", backlog,
             {"observedAt": -1, "oldest": 0}, "future_backlog_time"),
            ("backlog below limit", backlog, {"oldest": -SECOND + 1}, "within_limits"),
            ("backlog at limit", backlog, {"oldest": -SECOND}, "within_limits"),
            ("backlog exceeds limit by one microsecond", backlog, {"oldest": -SECOND - 1}, BACKLOG),
            ("zero limit and zero age", backlog, {"oldest": 0, "backlogLimit": 0}, "within_limits"),
            ("zero limit and nonzero age", backlog, {"oldest": -1, "backlogLimit": 0}, BACKLOG),
            ("inconsistent events dominate overdue age", {"source": 1, "inconsistent": 1},
             {"oldest": -2 * SECOND}, ALERT),
            ("orphaned assignment is independent of backlog", {"orphaned": 1}, {}, ALERT),
            ("inconsistent batch is independent of backlog", {"inconsistentBatches": 1}, {}, ALERT),
        )
        for name, changes, overrides, reason in cases:
            with self.subTest(case=name):
                x = {"version": 1, "observedAt": 0, "asOf": 0, "oldest": None, "backlogLimit": SECOND} | overrides
                counts = dict.fromkeys(COUNTER_FIELDS, 0) | changes
                observation = {
                    "observedAtUtc": timestamp(x["observedAt"]),
                    "aggregate": {dst: counts[src] for src, dst in COUNTER_FIELDS.items()} | {
                        "schemaVersion": x["version"],
                        "oldestUnverifiedEventAtUtc": None if x["oldest"] is None else timestamp(x["oldest"]),
                    },
                }
                actual = self.result(
                    reconciliation.evaluate, observation, instant(x["asOf"]),
                    timedelta(microseconds=x["backlogLimit"]),
                )
                status, actual_reason = ("invalid", actual) if isinstance(actual, str) else actual
                self.assertEqual(actual_reason, reason)
                self.vector("evaluate", name, x | {"counts": counts}, {"status": status, "reason": actual_reason})

    def stage_vectors(self):
        path = self.work / "stage.sqlite3"

        def snapshot():
            latest = read_table(path, "last_sample", "SELECT started_utc FROM last_sample")
            rows = read_table(path, "notices", """SELECT notification_id, reason, opened_utc, closed_utc
                FROM notices ORDER BY opened_utc""")
            return {"lastSample": offset(latest[0][0]) if latest else None, "notices": [
                {"id": n, "reason": r, "opened": offset(o), "closed": offset(c)} for n, r, o, c in rows
            ]}

        cases = (
            ("unknown status", "unavailable", COLLECTOR, 0, 100, "invalid_notice_status"),
            ("collector is not a valid alert reason", "alert", COLLECTOR, 0, 101, "invalid_notice_status"),
            ("first backlog alert", "alert", BACKLOG, 0, 102, "recorded"),
            ("same alert retains initial identity", "alert", BACKLOG, 1, 103, "recorded"),
            ("collector failure leaves audit notice open", "invalid", "capture_failed", 2, 104, "recorded"),
            ("collector retry ignores changing internal reason", "invalid", "bad_socket", 3, 105, "recorded"),
            ("anomaly closes collector only", "alert", ALERT, 4, 106, "recorded"),
            ("unordered healthy cannot resolve", "healthy", "within_limits", 3, 107, "notice_sample_out_of_order"),
            ("same instant cannot resolve", "healthy", "within_limits", 4, 108, "notice_sample_out_of_order"),
            ("healthy closes both audit reasons", "healthy", "within_limits", 5, 109, "recorded"),
            ("ID collision cannot reopen", "alert", BACKLOG, 6, 102, "notice_state_unavailable"),
            ("reopened incident gets fresh identity", "alert", BACKLOG, 6, 110, "recorded"),
            ("new collector failure opens independently", "invalid", "capture_failed", 7, 111, "recorded"),
            ("healthy also closes collector", "healthy", "within_limits", 8, 112, "recorded"),
        )
        for name, status, reason, started, candidate, expected in cases:
            with self.subTest(case=name):
                before = snapshot()
                candidate_id = id_for(candidate)
                with patch.object(staging, "uuid4", return_value=candidate_id):
                    actual = self.result(staging.record, path, status, reason, instant(started)) or "recorded"
                self.assertEqual(actual, expected)
                sample = {"status": status, "reason": reason, "started": started, "freshId": candidate_id}
                self.vector("stage", name, {"state": before, "sample": sample}, {"status": actual, "state": snapshot()})

    def settlement_vectors(self):
        directory = self.work / "broker"
        directory.mkdir(mode=0o700)
        path = directory / transfer.INBOX_FILE

        def snapshot():
            bindings = read_table(path, "queue_binding", "SELECT queue_scope FROM queue_binding")
            rows = read_table(path, "received", "SELECT notification_id, reason, received_utc FROM received ORDER BY rowid")
            return {"scope": bindings[0][0] if bindings else None,
                    "rows": [receipt(n, r, offset(t)) for n, r, t in rows]}

        cases = (
            ("invalid UUID", "invalid", BACKLOG, RECEIVED, NAMESPACE, True, "invalid_broker_notice"),
            ("UUID with uppercase hex", id_for(0xAB).upper(), BACKLOG, RECEIVED, NAMESPACE, True, "invalid_broker_notice"),
            ("UUID version mismatch", str(UUID(int=13, version=1)), BACKLOG,
             RECEIVED, NAMESPACE, True, "invalid_broker_notice"),
            ("UUID variant mismatch", "00000000-0000-4000-7000-000000000001", BACKLOG,
             RECEIVED, NAMESPACE, True, "invalid_broker_notice"),
            ("fixed reason has no trailing newline", NOTICE, BACKLOG + "\n", RECEIVED,
             NAMESPACE, True, "invalid_broker_notice"),
            ("missing UTC provenance", NOTICE, BACKLOG, RECEIVED, NAMESPACE, False, "invalid_broker_receipt_time"),
            ("first receipt committed before completion", NOTICE, BACKLOG, RECEIVED, NAMESPACE, True, "stored"),
            ("later replay does not replace first receipt", NOTICE, BACKLOG, RECEIVED + 1, NAMESPACE, True, "duplicate"),
            ("same ID and conflicting reason", NOTICE, ALERT, RECEIVED + 2, NAMESPACE, True, "broker_notice_conflict"),
            ("correct notice in wrong queue", NOTICE, BACKLOG, RECEIVED + 3, OTHER_NAMESPACE,
             True, "broker_inbox_binding_mismatch"),
            ("same reason with new ID", OTHER_NOTICE, BACKLOG, RECEIVED + 4, NAMESPACE, True, "stored"),
            ("independent collector notice", id_for(9), COLLECTOR, RECEIVED + 5, NAMESPACE, True, "stored"),
            ("older replay cannot change later receipt", OTHER_NOTICE, BACKLOG, RECEIVED, NAMESPACE, True, "duplicate"),
        )
        for name, notice, reason, received, namespace, utc, expected in cases:
            with self.subTest(case=name):
                before = snapshot()
                completed = []
                when = instant(received) if utc else instant(received).replace(tzinfo=None)
                actual = self.result(
                    transfer.settle_notice, directory, namespace, notice, reason.encode("ascii"), when,
                    lambda completed=completed: completed.append(snapshot()),
                )
                after = snapshot()
                self.assertEqual(actual, expected)
                self.assertEqual(completed, [after] if expected in ("stored", "duplicate") else [])
                delivery = {"scope": transfer.queue_scope(namespace), "receipt": receipt(notice, reason, received),
                            "utc": utc}
                self.vector("settle", name, {"state": before, "delivery": delivery},
                            {"status": actual, "state": after, "complete": bool(completed)})

    def ack_vector(self, name, expected, *, sql=False, receipt_override=None, binding_override=None,
                   available=True, has_receipt=True, approval_override=None, body_override=None, clocks=None,
                   signature=True, called=False, queue=QUEUE, version=1, pin=True, padding=0):
        with self.subTest(case=name):
            when = clocks if clocks is not None else (OBSERVED,) * 3
            utc_clock = iter(instant(t) for t in when)
            body = {"version": 1, "notificationId": NOTICE, "reason": BACKLOG,
                    "receivedAtUtc": timestamp(RECEIVED), "acknowledgedAtUtc": timestamp(ACKNOWLEDGED)}
            body |= body_override or {}
            source_receipt = receipt() | (receipt_override or {})
            approval = {"version": 1, "runId": RUN_ID, "notificationId": NOTICE, "reason": BACKLOG,
                        "signerId": SIGNER, "signerPublicKey": PUBLIC_KEY,
                        "notBefore": timestamp(BEGIN, precision="seconds"),
                        "expiresAt": timestamp(EXPIRES, precision="seconds")}
            sql_raw = None
            sql_model, monitor_model = None, None
            if sql:
                sql_body = {"version": version, "queueId": queue, "notificationId": source_receipt["id"],
                            "reason": source_receipt["reason"], "receivedAtUtc": timestamp(source_receipt["receivedAt"])}
                sql_raw = encoded(sql_body) + b" " * padding
                digest_pin = digest(sql_raw) if pin else "a" * 64
                approval |= {"queueId": QUEUE, "receiptSha256": digest_pin}
                sql_model = {"bytes": len(sql_raw), "expectedDigest": digest_pin, "actualDigest": digest(sql_raw),
                             "expectedQueue": QUEUE,
                             "actual": {"queue": queue, "version": version, "receipt": source_receipt}}
            else:
                directory = self.work / name.replace(" ", "-")
                directory.mkdir(mode=0o700)
                approval |= {"target": TARGET, "monitorClientId": MONITOR, "inboxDir": str(directory)}
                scope = monitor_binding(notice_blob_target(TARGET), MONITOR)
                binding = scope if binding_override is None else binding_override
                rows = [source_receipt] if available and has_receipt else []
                if available:
                    page = {"notices": [{"notificationId": r["id"], "reason": r["reason"]} for r in rows],
                            "hasMore": False}
                    receiver.receive_page(directory, binding, lambda: instant(source_receipt["receivedAt"]), lambda *_: page)
                monitor_model = {"available": available, "expected": {"stream": scope[0], "monitor": scope[1]},
                                 "actual": {"stream": binding[0], "monitor": binding[1]} if available else None,
                                 "rows": rows}
            approval |= approval_override or {}
            approval_raw = encoded(approval)
            approval_sha = digest(approval_raw)
            body.setdefault("approvalSha256", approval_sha)
            signature_verifier = Mock(side_effect=None if signature else
                                      reconciliation.InvalidInput("invalid_oncall_ack_signature"))
            with patch.object(ack, "check_signature", signature_verifier):
                actual = self.result(
                    ack.verify, approval_raw, approval_sha, encoded(body), b"synthetic verifier input",
                    lambda: next(utc_clock),
                    sql_receipt=sql_raw,
                )
            if isinstance(actual, dict):
                self.assertEqual(actual["notificationId"], body["notificationId"])
                self.assertEqual(actual["receivedAtUtc"], body["receivedAtUtc"])
                self.assertEqual(actual["acknowledgedAtUtc"], body["acknowledgedAtUtc"])
                actual = actual["status"]
            self.assertEqual(actual, expected)
            self.assertEqual(signature_verifier.call_count, int(called))
            if called:
                self.assertEqual(signature_verifier.call_args.kwargs["namespace"], ack.SQL_NAMESPACE if sql else ack.NAMESPACE)
            self.vector("ack", name, {
                "notBefore": offset(approval["notBefore"]), "expires": offset(approval["expiresAt"]),
                "approvalDigest": approval_sha, "notificationId": approval["notificationId"], "reason": approval["reason"],
                "signer": f"entra:{approval['signerId']}", "ackDigest": body["approvalSha256"],
                "receipt": receipt(body["notificationId"], body["reason"], offset(body["receivedAtUtc"])),
                "acknowledgedAt": offset(body["acknowledgedAtUtc"]), "observed": when[0], "confirmed": when[1],
                "checked": when[2], "signatureAccepted": signature, "monitor": monitor_model, "sql": sql_model,
            }, actual)

    def acknowledgment_vectors(self):
        window = "oncall_ack_out_of_window"
        bad_time = "invalid_oncall_ack_time"
        regression = "oncall_ack_clock_regressed"
        mismatch = "oncall_ack_receipt_mismatch"
        bad_scope = "oncall_ack_inbox_scope_mismatch"
        self.ack_vector("committed monitor receipt plus independent ACK", "verified", called=True)
        self.ack_vector("missing inbox", "oncall_ack_inbox_unavailable", available=False)
        self.ack_vector("poll without notification receipt", mismatch, has_receipt=False)
        self.ack_vector("received different notification", mismatch, receipt_override={"id": OTHER_NOTICE})
        self.ack_vector("received different fixed reason", mismatch, receipt_override={"reason": ALERT})
        self.ack_vector("receipt time differs by one microsecond", mismatch, receipt_override={"receivedAt": RECEIVED - 1})
        bound = monitor_binding(notice_blob_target(TARGET), MONITOR)
        self.ack_vector("wrong stream", bad_scope, binding_override=(bound[0] + "-other", bound[1]))
        self.ack_vector("wrong monitor", bad_scope, binding_override=(bound[0], "entra:" + OTHER_NOTICE))
        self.ack_vector("monitor is not independent signer", "invalid_oncall_ack_signer",
                        approval_override={"signerId": MONITOR})
        self.ack_vector("empty approval window", "invalid_oncall_ack_approval",
                        approval_override={"expiresAt": timestamp(BEGIN, precision="seconds")})
        self.ack_vector("ACK does not match notification approval", "invalid_oncall_ack",
                        body_override={"notificationId": OTHER_NOTICE})
        self.ack_vector("ACK does not match approved fixed reason", "invalid_oncall_ack", body_override={"reason": ALERT})
        self.ack_vector("ACK does not match exact approval digest", "invalid_oncall_ack",
                        body_override={"approvalSha256": "a" * 64})
        self.ack_vector("observation preceding start", window, clocks=(BEGIN - 1, OBSERVED, OBSERVED))
        self.ack_vector("observation exactly at expiry", window, clocks=(EXPIRES,) * 3)
        self.ack_vector("all timestamps at inclusive start", "verified", called=True, clocks=(BEGIN,) * 3,
                        receipt_override={"receivedAt": BEGIN},
                        body_override={"receivedAtUtc": timestamp(BEGIN), "acknowledgedAtUtc": timestamp(BEGIN)})
        self.ack_vector("receipt before approval start", bad_time, body_override={"receivedAtUtc": timestamp(BEGIN - 1)})
        self.ack_vector("ACK precedes receipt", bad_time, body_override={"acknowledgedAtUtc": timestamp(RECEIVED - 1)})
        self.ack_vector("ACK later than verification", bad_time, body_override={"acknowledgedAtUtc": timestamp(OBSERVED + 1)})
        self.ack_vector("window expires after receipt read", window, clocks=(OBSERVED, EXPIRES, EXPIRES))
        self.ack_vector("window expires during signature check", window, clocks=(OBSERVED, OBSERVED, EXPIRES), called=True)
        self.ack_vector("approval still valid one microsecond before expiry", "verified",
                        clocks=(EXPIRES - 1,) * 3, called=True)
        self.ack_vector("clock regression after receipt read", regression, clocks=(OBSERVED, OBSERVED - 1, OBSERVED))
        self.ack_vector("clock regression after signature check", regression,
                        clocks=(OBSERVED, OBSERVED + 1, OBSERVED), called=True)
        self.ack_vector("monitor receipt without valid independent ACK", "invalid_oncall_ack_signature",
                        signature=False, called=True)
        self.ack_vector("pinned SQL receipt plus independent ACK", "verified", sql=True, called=True)
        self.ack_vector("SQL receipt digest differs", "oncall_ack_receipt_digest_mismatch", sql=True, pin=False)
        self.ack_vector("oversized SQL receipt", "oncall_ack_receipt_digest_mismatch", sql=True, padding=4096)
        self.ack_vector("digest-matched receipt from wrong SQL queue", mismatch, sql=True, queue=OTHER_NOTICE)
        self.ack_vector("digest-matched receipt has wrong SQL version", mismatch, sql=True, version=2)
        self.ack_vector("digest-matched SQL receipt refers to another notification", mismatch, sql=True,
                        receipt_override={"id": OTHER_NOTICE})
        self.ack_vector("digest-matched SQL receipt time differs", mismatch, sql=True,
                        receipt_override={"receivedAt": RECEIVED + 1})
        self.ack_vector("SQL receipt alone cannot verify ACK", "invalid_oncall_ack_signature", sql=True,
                        signature=False, called=True)

    def test_offline_notices_match_lean(self):
        self.evaluation_vectors()
        self.stage_vectors()
        self.settlement_vectors()
        self.acknowledgment_vectors()

        lean = os.environ.get("LEAN_BIN", "lean")
        version = subprocess.run([lean, "--version"], cwd=SPEC, text=True, capture_output=True,
                                 check=True, timeout=20)
        self.assertRegex(version.stdout, r"Lean \(version 4\.19\.0,")
        model = SPEC / "LocalAuditNotices.lean"
        proofs = [f"LocalAuditNotices.{name}" for name in THEOREMS]
        checked = subprocess.run(
            [lean, "-DwarningAsError=true", "--stdin"], cwd=SPEC, text=True, capture_output=True, timeout=90,
            input=model.read_text(encoding="utf-8") + "".join(f"\n#print axioms {name}\n" for name in proofs),
        )
        self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
        self.assertEqual(checked.stdout.splitlines(), [f"'{name}' does not depend on any axioms" for name in proofs])

        compared = subprocess.run(
            [lean, "--run", model.name], cwd=SPEC, text=True, capture_output=True, timeout=90,
            input="".join(encoded(query).decode("ascii") for _, query, _ in self.vectors),
        )
        self.assertEqual(compared.returncode, 0, compared.stderr + compared.stdout[:500])
        output = compared.stdout.splitlines()
        self.assertEqual(len(output), len(self.vectors))
        for (name, query, expected), answer in zip(self.vectors, output, strict=True):
            with self.subTest(mode=query["mode"], case=name):
                self.assertEqual(json.loads(answer), expected)
        print(f"Lean/Python: {len(output)} matched audit notice vectors.")


if __name__ == "__main__":
    unittest.main()
