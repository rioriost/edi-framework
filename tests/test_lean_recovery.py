"""Differential checks against the offline P3 recovery, watcher and qualification verifiers."""

import json
import hashlib
import os
import subprocess
import sys
import unittest
from base64 import b64encode
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "spec" / "lean"
sys.path[:0] = [str(ROOT / "labs" / "p3" / name) for name in ("recovery", "edi-ha")]

import inventory as inv  # noqa: E402
import project_suppression as suppression  # noqa: E402
import qualify  # noqa: E402
import test_verify_recovery as recovery_fixture  # noqa: E402
import verify_recovery as vr  # noqa: E402
import watch  # noqa: E402
from test_inventory import Bundle  # noqa: E402
from test_qualify import SUBSCRIPTION, control  # noqa: E402
from test_watch import Fixture, uid  # noqa: E402

EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
WRONG_PIN = "0" * 64
dispatch = recovery_fixture.dispatch
RECOVERY_PROOFS = (
    "recovery_targets_iff",
    "four_system_prefix_is_shortest",
    "derived_prefix_requires_nonempty_verified_counts",
    "approved_objectives_are_bounded",
    "reconciliation_requires_fences_and_prefix",
    "resumption_requires_fresh_dispatch",
    "cutover_requires_current_epoch_and_past_approval",
    "approved_recovery_binds_exact_reconciliation",
    "transient_after_publish_is_rejected",
    "bracket_requires_new_post_reversal_order",
    "paired_arm_observations_bind_roles_request_and_timeline",
    "paired_inventory_requires_distinct_fences",
    "paired_blob_reads_require_stable_etag_and_window",
    "paired_queue_requires_two_empty_observations",
)
SUPPRESSION_PROOFS = (
    "retain_iff_accepted_transport",
    "hold_iff_unknown_without_transport",
    "ignore_iff_unattempted_queued",
    "sql_projection_requires_bounded_unique_join",
)


def stamp(value):
    return (datetime.fromisoformat(value) - EPOCH) // timedelta(microseconds=1)


def encoded(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def raw(value):
    return encoded(value).encode()


def timeline(value, pairs):
    return {name: stamp(value[field]) for name, field in pairs.items()}


def rows(value):
    return [{"sequence": r["sequence"], "committed": stamp(r["committedUtc"]), "digests": r["digests"]}
            for r in value]


def source_input(s):
    measured = ({"version": s["version"], "closed": stamp(s["sourceClosedUtc"]), "count": s["checkpointCount"]}
                if "version" in s else None)
    return {"incident": stamp(s["incidentUtc"]), "epoch": s["routingEpoch"], "rows": rows(s["checkpoints"]),
            "measured": measured, "unknown": s["unknownDeliveries"], "confirmed": s["confirmedDeliveries"]}


def reconciliation_input(r):
    return {
        "previous": r["previousEpoch"], "epoch": r["routingEpoch"],
        **timeline(r["oldFenceUtc"], {"ingressFence": "ingress", "writeFence": "writes", "egressFence": "egress"}),
        **timeline(r, {"newFence": "newEgressFencedUtc", "started": "restoreStartedUtc",
                       "ready": "restoreReadyUtc", "reconciled": "reconciledUtc"}),
        "rows": rows(r["checkpoints"]), "rowsText": encoded(r["checkpoints"]),
        "held": r["heldUnknownDeliveries"], "retained": r["retainedConfirmedDeliveries"],
    }


def resumption_input(r):
    return {
        **timeline(r, {"approved": "approvedUtc", "routed": "routedUtc", "enabled": "newEgressEnabledUtc",
                       "intake": "intakeSucceededUtc", "ack": "deliveryAckedUtc"}),
        "probe": r["probeDeliveryId"],
        "emitted": [{"id": d["deliveryId"], "sent": stamp(d["sentUtc"])} for d in r["emittedDeliveries"]],
    }


def report_input(r):
    if r is None:
        return None
    return {"version": r.get("sourceVersion"), "previous": r["previousEpoch"], "epoch": r["routingEpoch"],
            "rows": rows(r["checkpoints"]), "rowsText": encoded(r["checkpoints"]),
            "sourceSha": r["sourceSha256"], "approvalPin": r["checkpointInputApprovalSha256"]}


def objectives_input(o, pin):
    return {"version": o["version"], "scope": o["scope"], "sourceSha": o["sourceSha256"],
            "epoch": o["routingEpoch"], "pin": pin, "actualSha": vr.digest(raw(o)),
            "limits": {"rpo": o["rpoLimitSeconds"], "rto": o["rtoLimitSeconds"]}}


def recovery_input(s, r, resumed=None, approved=None, report=None):
    return {"source": source_input(s), "reconciliation": reconciliation_input(r), "resumed": resumed,
            "approved": approved, "report": report_input(report)}


def verdict(r):
    if r is None:
        return None
    return {"rpoMicros": round(r["rpoSeconds"] * 1_000_000),
            "rtoMicros": round(r["rtoSeconds"] * 1_000_000) if "rtoSeconds" in r else None,
            "rpoOk": r["rpoTargetMet"], "rtoOk": r.get("rtoTargetMet"),
            "recovered": r["recoveredCheckpoints"], "missing": r["missingSuffixCheckpoints"]}


def readbacks(source, epoch, counts):
    binding = {"version": 1, "sourceSha256": vr.digest(raw(source)), "routingEpoch": epoch}
    return {system: {**binding, "system": system,
                     "checkpoints": [{"sequence": r["sequence"], "digest": r["digests"][system]}
                                     for r in source["checkpoints"][:count]]}
            for system, count in zip(vr.SYSTEMS, counts, strict=True)}


def checkpoint_approval(source, epoch, observed):
    return {"version": 1, "sourceSha256": vr.digest(raw(source)), "routingEpoch": epoch,
            "readbackSha256": {system: vr.digest(raw(data)) for system, data in observed.items()}}


def derive_input(source, approval, pin, observed):
    return {"source": source_input(source), "sourceSha": vr.digest(raw(source)),
            "approvalSourceSha": approval["sourceSha256"], "approvalSha": vr.digest(raw(approval)),
            "approvalPin": pin, "approvalVersion": approval["version"], "epoch": approval["routingEpoch"],
            "pins": approval["readbackSha256"],
            "observations": {system: {"version": r["version"], "system": r["system"], "sourceSha": r["sourceSha256"],
                                      "epoch": r["routingEpoch"], "actualSha": vr.digest(raw(r)),
                                      "rows": r["checkpoints"]} if (r := observed.get(system)) is not None else None
                             for system in vr.SYSTEMS}}


def plan_input(fixture):
    p = fixture.plan
    return {"pin": vr.digest(fixture.raw()), "cluster": p["cluster_id"], "run": p["run_id"],
            "route": encoded(fixture.route["writer"]), "sampleSeconds": p["sample_limit_s"],
            **timeline(p, {"start": "start_utc", "requestBy": "request_by_utc", "finish": "finish_by_utc"})}


def roles_input(nodes):
    return {r["role"]: {"id": r["id"], "zone": r["zone"]} for r in nodes}


def request_input(d):
    return {"method": d["method"], "path": d["path"], "api": d["api_version"], "mode": d["mode"],
            "status": d["http_status"], "id": d["request_id"]}


def inventory_input(d):
    return {"sql": [encoded([k, v]) for k, v in d["sql"].items()],
            "blobs": d["blobs"], "bus": list(map(encoded, d["broker"])),
            "dispatch": list(map(encoded, d["dispatch"])), "partner": list(map(encoded, d["partner"])),
            "queueEmpty": encoded(d["queue"]) == encoded(watch.EMPTY["queue"])}


def watch_input(fixture, stream):
    records = []
    for data in stream:
        r = json.loads(data)
        kind, d = r["type"], r["data"]
        record = dict.fromkeys(("route", "tls", "inventory", "roles", "attempt", "request", "reversal",
                                "transient", "ack"))
        record.update(kind=kind, observedAt=stamp(r["at"]), previous=r["previous_sha256"], digest=vr.digest(data),
                      route=encoded(d["writer"]) if "writer" in d else None, tls=d.get("db_tls"))
        if kind in ("ready", "final"):
            record["inventory"] = inventory_input(d["inventory"])
        if kind == "ready":
            record["roles"] = roles_input(d["nodes"])
        if kind == "begin":
            record["attempt"] = {"key": d["key"], "index": d["attempt"], "resume": d["resume"]}
        if kind == "request":
            record["request"] = request_input(d)
        if kind == "reversal":
            record["reversal"] = {"id": d["request_id"], "status": d["lro_http_status"], "terminal": d["lro_status"],
                                  "route": encoded(d["writer"]), "roles": roles_input(d["nodes"])}
        if kind == "transient":
            record["transient"] = {"key": d["key"], "stage": d["at_stage"], "code": d["sqlstate"],
                                   "noEgress": d["broker"] == d["dispatch"] == d["partner"] == []}
        if kind == "ack":
            a = d["functional_ack"]
            partner = {"delivery_id": a["delivery_id"], "sha256": fixture.p2.outbox_hash(d["key"])}
            bus = {k: d["broker"][0][k] for k in ("message_id", "sha256")} | {"sequence": d["sequence"]}
            record["ack"] = {"key": d["key"], "delivery": a["delivery_id"], "auth": a["auth"],
                             "status": a["http_status"], "sequence": d["sequence"], "sql": encoded([d["key"], d["sql"]]),
                             "blob": d["blob_sha256"], "bus": encoded(bus),
                             "dispatch": list(map(encoded, d["dispatch"])), "partner": list(map(encoded, d["partner"])),
                             "expectedDispatch": encoded({"stage": "dispatch-started", **partner}),
                             "expectedPartner": encoded(partner)}
        records.append(record)
    return {"plan": plan_input(fixture), "keys": [fixture.key(i) for i in range(1, 33)], "records": records}


def arm_input(f, receipt):
    def observed(r):
        return {"version": r["version"], "status": r["status"], "observedAt": stamp(r["at"]),
                "pin": r["plan_sha256"], "run": r["run_id"], "deployment": r["deployment_run"],
                "route": encoded(r["writer"]), "roles": roles_input(r["nodes"])}

    post, poll = receipt["post"], receipt["terminal"]
    expected = control(f)["post"]
    return {"plan": plan_input(f), "expectedOperation": expected["operation_path"], "expectedId": expected["request_id"],
            "roles": roles_input(f.events[0][2]["nodes"]), "ready": stamp(f.at(0)), "request": stamp(f.at(6)),
            "reversal": stamp(f.at(12)),
            "observed": {"version": receipt["version"], "pin": receipt["plan_sha256"],
                         "deployment": receipt["deployment_run"], "before": observed(receipt["before"]),
                         "after": observed(receipt["after"]), "post": request_input(post), "sent": stamp(post["sent_at"]),
                         "accepted": stamp(post["at"]), "pollAt": stamp(poll["at"]), "postOperation": post["operation_path"],
                         "pollOperation": poll["operation_path"], "pollMethod": poll["method"], "pollApi": poll["api_version"],
                         "pollId": poll["request_id"], "pollStatus": poll["http_status"], "pollTerminal": poll["status"]}}


class LeanRecoveryComparison(unittest.TestCase):
    def compare(self, name, mode, model, production, valid=True):
        try:
            result = production()
        except (vr.InvalidEvidence, watch.Rejected):
            self.assertFalse(valid, name)
            result = False if mode in {"cutover", "arm", "inventory", "blob", "queue"} else None
        else:
            self.assertTrue(valid, name)
        self.vectors.append((name, {"mode": mode, "input": model}, result))

    def recovery_cases(self):
        f = recovery_fixture.RecoveryEvidenceTests()
        f.setUp()
        s, final = f.source, f.recovery
        pre = f.reconciliation()
        for name, sc, r, valid in (
            ("synthetic exact limits", s, final, True),
            ("both targets missed", s, final | {"checkpoints": final["checkpoints"][:1],
                                               "deliveryAckedUtc": "2026-11-28T05:00:00.000001Z"}, True),
            ("rewritten source commit instant", s, final | {"checkpoints": [
                final["checkpoints"][0], final["checkpoints"][1] | {"committedUtc": "2026-11-28T00:45:00.000001Z"}]},
             False),
            ("RTO limit minus one microsecond", s, final | {"deliveryAckedUtc": "2026-11-28T04:59:59.999999Z"}, True),
            ("replayed epoch", s, final | {"routingEpoch": 10}, False),
            ("different previous epoch", s, final | {"previousEpoch": 9}, False),
            ("negative source epoch", s | {"routingEpoch": -1}, final | {"previousEpoch": -1}, False),
            ("missing source boundary", s | {"checkpoints": pre["checkpoints"]}, final, False),
            ("old fence before incident", s, final | {"oldFenceUtc": final["oldFenceUtc"] | {
                "writes": "2026-11-28T00:59:59.999999Z"}}, False),
            ("start before old egress fence", s, final | {"restoreStartedUtc": "2026-11-28T01:02:59Z"}, False),
            ("new egress must already be fenced", s, final | {"newEgressFencedUtc": "2026-11-28T01:04:00.000001Z"}, False),
            ("reconciliation before restore", s, final | {"reconciledUtc": "2026-11-28T02:44:59Z"}, False),
            ("routed before approval", s, final | {"routedUtc": "2026-11-28T03:29:59Z"}, False),
            ("reordered suppression", s | {"unknownDeliveries": ["c" * 64, "a" * 64]},
             final | {"heldUnknownDeliveries": ["a" * 64, "c" * 64], "probeDeliveryId": "d" * 64,
                      "emittedDeliveries": [dispatch("d")]}, True),
            ("unknown overlaps confirmed", s | {"unknownDeliveries": ["b" * 64]},
             final | {"heldUnknownDeliveries": ["b" * 64]}, False),
            ("confirmed missing", s, final | {"retainedConfirmedDeliveries": []}, False),
            ("repeat unknown", s, final | {"emittedDeliveries": [dispatch("c"), dispatch("a")]}, False),
            ("repeat confirmed", s, final | {"emittedDeliveries": [dispatch("c"), dispatch("b")]}, False),
            ("repeat emitted ID", s, final | {"emittedDeliveries": [dispatch("c"), dispatch("c")]}, False),
            ("unknown probe", s, final | {"probeDeliveryId": "d" * 64}, False),
            ("probe before intake", s, final | {"intakeSucceededUtc": "2026-11-28T04:31:00.000001Z"}, False),
            ("unrelated dispatch while fenced", s, final | {"emittedDeliveries": [
                dispatch("c"), dispatch("d", "2026-11-28T04:30:59.999999Z")]}, False),
            ("dispatch after ACK", s, final | {"emittedDeliveries": [dispatch("c", "2026-11-28T05:00:00.000001Z")]}, False),
            ("inclusive dispatch at ACK", s, final | {"emittedDeliveries": [dispatch("c", final["deliveryAckedUtc"])]}, True),
            ("digest shape", s, final | {"emittedDeliveries": [dispatch("C")]}, False),
        ):
            reconciliation = {k: r[k] for k in pre}
            self.compare(name, "recovery", recovery_input(sc, reconciliation, resumption_input(r)),
                         lambda sc=sc, r=r: verdict(vr.evaluate(sc, r)), valid)
        for delta in (-1, 0, 1):
            src, restored = deepcopy(s), deepcopy(pre)
            t = datetime.fromisoformat(restored["checkpoints"][-1]["committedUtc"]) + timedelta(microseconds=delta)
            src["checkpoints"][1]["committedUtc"] = restored["checkpoints"][-1]["committedUtc"] = (
                t.isoformat().replace("+00:00", "Z"))
            self.compare(f"pre-resume RPO offset {delta}", "recovery", recovery_input(src, restored),
                         lambda src=src, restored=restored: verdict(vr.evaluate_pre_resume(src, restored)))
        for name, r in (
            ("empty recovered prefix", pre | {"checkpoints": []}),
            ("skipped checkpoint", pre | {"checkpoints": s["checkpoints"][::2]}),
            ("rewritten source effect", pre | {"checkpoints": [pre["checkpoints"][0] | {
                "digests": pre["checkpoints"][0]["digests"] | {"audit": WRONG_PIN}}]}),
            ("duplicate delivery", pre | {"heldUnknownDeliveries": pre["heldUnknownDeliveries"] * 2}),
        ):
            self.compare(name, "recovery", recovery_input(s, r), lambda r=r: vr.evaluate_pre_resume(s, r), False)

    def derive_cases(self):
        f = recovery_fixture.RecoveryEvidenceTests()
        f.setUp()
        source = f.source
        full = readbacks(source, 11, [3, 3, 3, 3])
        pinned = checkpoint_approval(source, 11, full)
        short = readbacks(source, 11, [3, 3, 3, 1])
        for name, current, override, pin, valid in (
            ("full common prefix", full, {}, None, True),
            ("uneven aligned readbacks", short, {}, None, True),
            ("another shortest system", readbacks(source, 11, [3, 1, 2, 2]), {}, None, True),
            ("no common checkpoint", readbacks(source, 11, [3, 0, 2, 2]), {}, None, False),
            ("missing independent observer", {k: v for k, v in full.items() if k != "blob"}, pinned, None, False),
            ("unrelated receipt", full, {"sourceSha256": WRONG_PIN}, None, False),
            ("unapproved bytes", full, {}, WRONG_PIN, False),
            ("stale new routing epoch", full, {"routingEpoch": 10}, None, False),
            ("swapped observers", full | {"audit": full["blob"]}, {}, None, False),
            ("readback epoch mismatch", full | {"db": full["db"] | {"routingEpoch": 12}}, {}, None, False),
            ("gap past shortest prefix", short | {"db": short["db"] | {
                "checkpoints": short["db"]["checkpoints"][::2]}}, {}, None, False),
            ("conflict past shortest prefix", short | {"audit": short["audit"] | {
                "checkpoints": [*short["audit"]["checkpoints"][:2],
                                short["audit"]["checkpoints"][2] | {"digest": WRONG_PIN}]}}, {}, None, False),
            ("tampered readback after approval", short, pinned, None, False),
        ):
            approval = checkpoint_approval(source, 11, current) | override
            pin = pin if pin is not None else vr.digest(raw(approval))
            self.compare(name, "derive", derive_input(source, approval, pin, current),
                         lambda approval=approval, pin=pin, current=current: len(
                             vr.derive_checkpoints(raw(source), raw(approval), pin,
                                                   {k: raw(v) for k, v in current.items()})["checkpoints"]), valid)

    def approval_cases(self, workspace):
        f = recovery_fixture.RecoveryEvidenceTests()
        f.setUp()
        final, pre = f.recovery, f.reconciliation()
        s = f.source | {"version": 2, "checkpointCount": 3, "sourceClosedUtc": "2026-11-28T01:04:00Z"}
        observed = readbacks(s, 11, [3, 3, 3, 2])
        inputs = checkpoint_approval(s, 11, observed)
        report = vr.derive_checkpoints(raw(s), raw(inputs), vr.digest(raw(inputs)),
                                       {k: raw(v) for k, v in observed.items()})
        objectives = {"version": 1, "sourceSha256": report["sourceSha256"], "routingEpoch": report["routingEpoch"],
                      "scope": "same-region", "rpoLimitSeconds": 900, "rtoLimitSeconds": 14400}
        path = workspace / "objectives.json"
        for name, candidate, pin, source, reconciled, rb, valid in (
            ("measured exact targets", objectives, None, s, pre, report, True),
            ("tighter measured RPO", objectives | {"rpoLimitSeconds": 899}, None, s, pre, report, True),
            ("tighter measured RTO", objectives | {"rtoLimitSeconds": 14399}, None, s, pre, report, True),
            ("maximum approved objectives", objectives | {"rpoLimitSeconds": 2**31 - 1, "rtoLimitSeconds": 1},
             None, s, pre, report, True),
            ("objective out of range", objectives | {"rtoLimitSeconds": 2**31}, None, s, pre, report, False),
            ("objective zero", objectives | {"rpoLimitSeconds": 0}, None, s, pre, report, False),
            ("objective wrong region scope", objectives | {"scope": "regional-dr"}, None, s, pre, report, False),
            ("objective stale epoch", objectives | {"routingEpoch": 10}, None, s, pre, report, False),
            ("objective wrong source", objectives | {"sourceSha256": WRONG_PIN}, None, s, pre, report, False),
            ("objective wrong pin", objectives, WRONG_PIN, s, pre, report, False),
            ("measured source without objectives", None, None, s, pre, report, False),
            ("measured source without four readbacks", objectives, None, s, pre, None, False),
            ("source closes before old egress fence", objectives, None,
             s | {"sourceClosedUtc": "2026-11-28T01:02:00Z"}, pre, report, False),
            ("source closes after reconciliation", objectives, None,
             s | {"sourceClosedUtc": "2026-11-28T03:00:00.000001Z"}, pre, report, False),
            ("incomplete measured source count", objectives, None, s | {"checkpointCount": 2}, pre, report, False),
            ("readback disagreement", objectives, None, s, pre | {"checkpoints": s["checkpoints"]}, report, False),
            ("readback UTC spelling mismatch", objectives, None, s, pre | {"checkpoints": [
                pre["checkpoints"][0] | {"committedUtc": "2026-11-28T00:40:00.000000Z"}, pre["checkpoints"][1]]},
             report, False),
        ):
            if candidate is not None:
                path.write_bytes(raw(candidate))
                pin = pin if pin is not None else vr.digest(raw(candidate))
            args = SimpleNamespace(objectives=path if candidate else None, objectives_sha256=pin)
            model = recovery_input(source, reconciled, resumption_input(final),
                                   objectives_input(candidate, pin) if candidate else None, rb)
            self.compare(name, "recovery", model,
                         lambda source=source, reconciled=reconciled, args=args, rb=rb: verdict(
                             vr.evaluate(source, final | reconciled,
                                         objectives=vr.load_objectives(args, rb), checkpoint_report=rb)), valid)

        approved = objectives_input(objectives, vr.digest(raw(objectives)))
        limit = vr.ApprovedObjectives(approved["pin"], timedelta(seconds=900), timedelta(seconds=14400))
        a = {"sourceSha256": vr.digest(raw(s)), "reconciliationSha256": vr.digest(raw(pre)),
             "checkpointInputApprovalSha256": report["checkpointInputApprovalSha256"],
             "objectivesSha256": approved["pin"], "approvedUtc": final["approvedUtc"]}
        now = datetime.fromisoformat(a["approvedUtc"])

        class FixedTime(datetime):
            @classmethod
            def now(cls, tz=None):
                return now if tz is None else now.astimezone(tz)

        for name, mode, approval, pin, current, final_receipt, rb, limits, valid in (
            ("approved inclusive now", "cutover", a, None, 10, final, report, limit, True),
            ("stale controller epoch", "cutover", a, None, 9, final, report, limit, False),
            ("approval one microsecond in future", "cutover", a | {"approvedUtc": "2026-11-28T03:30:00.000001Z"},
             None, 10, final, report, limit, False),
            ("approval before reconciliation", "cutover", a | {"approvedUtc": "2026-11-28T02:59:59Z"},
             None, 10, final, report, limit, False),
            ("exact approved final", "final", a, None, 10, final, report, limit, True),
            ("final approval raw time differs", "final", a, None, 10,
             final | {"approvedUtc": "2026-11-28T03:30:00.000000Z"}, report, limit, False),
            ("final reconciliation differs", "final", a, None, 10,
             final | {"reconciledUtc": "2026-11-28T03:00:01Z"}, report, limit, False),
            ("approval pin differs", "final", a, WRONG_PIN, 10, final, report, limit, False),
            ("repinned readbacks despite unchanged prefix", "final", a, None, 10, final,
             report | {"checkpointInputApprovalSha256": WRONG_PIN}, limit, False),
            ("repinned objectives despite unchanged targets", "final", a, None, 10, final, report,
             vr.ApprovedObjectives(WRONG_PIN, limit.rpo_limit, limit.rto_limit), False),
            ("different source receipt hash", "final", a | {"sourceSha256": WRONG_PIN}, None, 10, final, report, limit, False),
            ("different reconciliation receipt hash", "final", a | {"reconciliationSha256": WRONG_PIN},
             None, 10, final, report, limit, False),
        ):
            digest = vr.digest(raw(approval))
            pin = pin if pin is not None else digest
            model = {
                "pre": recovery_input(s, pre, approved=approved | {"pin": limits.sha256, "actualSha": limits.sha256},
                                      report=rb),
                "approval": {"pin": pin, "actualSha": digest, "sourceSha": approval["sourceSha256"],
                             "recSha": approval["reconciliationSha256"], "inputPin": approval["checkpointInputApprovalSha256"],
                             "objectivesPin": approval["objectivesSha256"], "approved": stamp(approval["approvedUtc"]),
                             "approvedText": approval["approvedUtc"]},
                "sourceSha": vr.digest(raw(s)), "recSha": vr.digest(raw(pre)), "expectedRec": encoded(pre),
                "finalRec": encoded({k: final_receipt[k] for k in pre}), "finalApprovedText": final_receipt["approvedUtc"],
                "resumed": resumption_input(final_receipt), "currentEpoch": current, "checkedAt": stamp(now.isoformat()),
            }
            if mode == "cutover":
                with patch.object(vr, "datetime", FixedTime):
                    self.compare(
                        name, mode, model,
                        lambda approval=approval, pin=pin, rb=rb, limits=limits, current=current:
                        vr.verify_cutover_approval(raw(s), raw(pre), raw(approval), pin, rb,
                                                   objectives=limits, current_epoch=current)["result"] == "pass",
                        valid)
            else:
                self.compare(
                    name, mode, model,
                    lambda final_receipt=final_receipt, approval=approval, pin=pin, rb=rb, limits=limits:
                    verdict(vr.verify_approved(raw(s), raw(pre), final_receipt, raw(approval), pin, rb,
                                               objectives=limits)),
                    valid)

    def watch_cases(self):
        def record(f, index, **changes):
            f.events[index][2].update(changes)

        def offset(f, index, when):
            kind, _, data = f.events[index]
            f.events[index] = kind, when, data

        def remove_fresh_order(f):
            final = f.events[-1][2]["inventory"]
            final["sql"].pop(f.key(3))
            for k in ("blobs", "broker", "dispatch", "partner"):
                final[k].pop()
            del f.events[9:11]

        def healthy(f):
            f.events[5:7] = [("ack", 10, f.ack(2))]
            f.events.pop(7)
            f.events[7] = ("begin", 15, f.begin(3, 3))

        def no_overlap(f):
            healthy(f)
            offset(f, 3, 4)
            f.events[4:6] = [("ack", 5, f.ack(2)), ("request", 6, f.events[4][2])]

        for name, change, valid in (
            ("normal failover stream", lambda _: None, True),
            ("no transient necessary", healthy, True),
            ("no overlapping attempts", no_overlap, False),
            ("resumed key is not a fresh post-reversal order", remove_fresh_order, False),
            ("out-of-window sample by one microsecond", lambda f: offset(f, 8, 14.000001), False),
            ("wrong request id", lambda f: record(f, 7, request_id=uid(99)), False),
            ("no role reversal", lambda f: record(f, 7, nodes=f.events[0][2]["nodes"]), False),
            ("old writer tuple not retained", lambda f: record(f, 7, writer={}), False),
            ("unknown outcome", lambda f: f.events.insert(6, ("unknown", 8.5, {})), False),
            ("two POST attempts", lambda f: f.events.insert(5, ("request", 7, f.events[4][2])), False),
            ("not planned", lambda f: record(f, 4, mode="forced"), False),
            ("bad SQLSTATE", lambda f: record(f, 5, sqlstate="28P01"), False),
            ("transient after egress", lambda f: record(f, 5, dispatch=[{"stage": "dispatch-started"}]), False),
            ("transient wrong stage", lambda f: record(f, 5, at_stage="publish"), False),
            ("skip a resume stage", lambda f: record(f, 6, resume="publish"), False),
            ("retry ingress after pending ingress", lambda f: record(f, 6, resume="ingress"), False),
            ("out-of-order attempt", lambda f: record(f, 6, attempt=4), False),
            ("same record timestamp", lambda f: offset(f, 6, 8), False),
            ("unexpected inventory", lambda f: f.events[-1][2]["inventory"]["partner"].pop(), False),
            ("final before all evidence", lambda f: f.events.pop(10), False),
            ("no final", lambda f: f.events.pop(), True),
            ("valid start room 300s", lambda f: f.plan.update(finish_by_utc=f.at(300)), True),
            ("plan over 300s", lambda f: f.plan.update(finish_by_utc=f.at(300.000001)), False),
            ("sample limit over 45s", lambda f: f.plan.update(sample_limit_s=46), False),
        ):
            f = Fixture()
            change(f)
            stream = [r for _, r in f.stream()]

            def verify(f=f, stream=stream):
                checked = watch.Watch(f.raw(), f.cfg)
                for r in stream:
                    checked.feed(r)
                result = checked.receipt
                return ({"bracketMs": result["cutover_ack_bracket_ms"], "maxGapMs": result["max_sampled_ack_interval_ms"],
                         "orders": result["acknowledged_orders"], "attempts": result["attempts"],
                         "transients": result["verified_transients"]} if result else None)

            self.compare(name, "watch", watch_input(f, stream), verify, valid)

    def qualification_cases(self):
        f = Fixture(SUBSCRIPTION)
        verifier = watch.Watch(f.raw(), f.cfg)
        for _, r in f.stream():
            verifier.feed(r)
        for name, side, change in (
            ("exact paired ARM observations", "after", {}),
            ("swapped observations", "after", {"nodes": f.events[0][2]["nodes"]}),
            ("other run id", "before", {"run_id": uid(805)}),
            ("other plan pin", "before", {"plan_sha256": WRONG_PIN}),
            ("other deployment run", "after", {"deployment_run": "p3-ediha-20300101t0001z"}),
            ("same time as watcher ready", "before", {"at": f.at(0)}),
            ("wrong operation URL", "terminal", {"operation_path": "/another"}),
            ("wrong POST operation URL", "post", {"operation_path": "/another"}),
            ("POST dispatched at another time", "post", {"sent_at": f.at(6.000001)}),
            ("terminal observation after role readback", "terminal", {"at": f.at(12.000001)}),
            ("post completion response 202", "terminal", {"http_status": 202}),
            ("role readback after reversal", "after", {"at": f.at(12.000001)}),
        ):
            arm = deepcopy(control(f))
            arm[side].update(change)
            self.compare(name, "arm", arm_input(f, arm), lambda arm=arm: qualify.verify_arm(verifier, arm) is None,
                         valid=not change or name == "same time as watcher ready")

        ready = {"type": "ready", "at": f.at(0), "data": {"inventory": deepcopy(watch.EMPTY)},
                 "provenance": {"fence": {"epoch": uid(700), "from": f.at(0)}}}
        ending = {"type": "final", "at": f.at(18), "data": {"inventory": deepcopy(verifier.inventory)},
                  "provenance": {"fence": {"epoch": uid(701), "from": f.at(17)}}}

        def observed(r):
            fence = r["provenance"]["fence"]
            return {"kind": r["type"], "observedAt": stamp(r["at"]), "epoch": fence["epoch"],
                    "fencedFrom": stamp(fence["from"]), "inventory": inventory_input(r["data"]["inventory"])}

        for name, row in (
            ("independent pair matches", ending),
            ("fence starts before last ACK", ending | {"provenance": {"fence": {"epoch": uid(701), "from": f.at(16.999999)}}}),
            ("reused fence", ending | {"provenance": ready["provenance"]}),
            ("wrong final time", ending | {"at": f.at(18.000001)}),
            ("reordered partner inventory", ending | {"data": {"inventory": verifier.inventory | {
                "partner": verifier.inventory["partner"][::-1]}}}),
        ):
            self.compare(name, "inventory", {"readyAt": stamp(ready["at"]), "finalAt": stamp(f.at(18)),
                         "lastAck": stamp(f.at(17)), "expected": inventory_input(verifier.inventory),
                         "before": observed(ready), "after": observed(row)},
                         lambda row=row: qualify.verify_inventories(verifier, ready, row) is None, row is ending)

    def paired_data_cases(self):
        f = Fixture()
        artifacts = Bundle(f).artifacts
        blob = artifacts["blob"]
        keys = [f.key(i) for i in range(1, 4)]

        def listing(d):
            return {"observedAt": stamp(d["at"]), "complete": d["next"] is None,
                    "items": [{"name": e["name"], "tag": e["etag"], "size": e["size"], "kind": e["kind"]}
                              for e in d["items"]]}

        expected = []
        for key in keys:
            payload = watch.P2.json_bytes(f.p2.order(key))
            expected.append({"name": f.p2.raw_sha256(key), "size": len(payload), "body": b64encode(payload).decode()})
        for name, phase, update, valid in (
            ("complete stable listings", "before", {}, True),
            ("ETag changes", "after", {"items": [blob["after"]["items"][0] | {"etag": '"0xF"'},
                                                  *blob["after"]["items"][1:]]}, False),
            ("unconsumed continuation", "after", {"next": "token"}, False),
            ("reordered complete listing", "after", {"items": blob["after"]["items"][::-1]}, True),
            ("list taken before fence", "before", {"at": f.at(16.999999)}, False),
            ("range before first list", "reads", {"at": f.at(16.999999)}, False),
            ("range lacks 206", "reads", {"http_status": 200}, False),
            ("range response ETag mismatches", "reads", {"etag": '"0xFFE"'}, False),
        ):
            data = deepcopy(blob)
            (data[phase][0] if phase == "reads" else data[phase]).update(update)
            model = {"opened": stamp(f.at(17)), "captured": stamp(f.at(18)), "before": listing(data["before"]),
                     "after": listing(data["after"]), "expected": expected,
                     "reads": [{"observedAt": stamp(r["at"]), "name": r["name"], "ifMatch": r["if_match"],
                                "tag": r["etag"], "status": r["http_status"], "body": r["body_b64"]} for r in data["reads"]]}
            self.compare(name, "blob", model,
                         lambda data=data: inv.blob_inventory(
                             data, f.p2, keys, watch.time_utc(f.at(17)), watch.time_utc(f.at(18)))
                         == [e["name"] for e in expected], valid)

        def queue(r):
            return {"observedAt": stamp(r["at"]), "metrics": [r["metrics"].get(k) for k in inv.METRICS],
                    "activePeek": len(r["peek"]["active"]), "deadLetterPeek": len(r["peek"]["dead_letter"])}

        for name, side, changes in (
            ("empty paired queue reads", "before", {}),
            ("missing metric despite empty peek", "after", {"metrics": {k: 0 for k in inv.METRICS if k != "scheduled"}}),
            ("positive transfer count", "after", {"metrics": inv.METRICS | {"transfer": 1}}),
            ("message present despite zero counts", "before", {"peek": {"active": ["present"], "dead_letter": []}}),
            ("negative observation ordering", "after", {"at": f.at(16.999999)}),
            ("late observation", "after", {"at": f.at(18.000001)}),
        ):
            data = deepcopy(artifacts["queue"])
            data[side].update(changes)
            self.compare(name, "queue", {"opened": stamp(f.at(17)), "captured": stamp(f.at(18)),
                                         "before": queue(data["before"]), "after": queue(data["after"])},
                         lambda data=data: inv.queue_inventory(data, watch.time_utc(f.at(17)), watch.time_utc(f.at(18)))
                         == {"active": 0, "dead_letter": 0}, not changes)

    def suppression_cases(self):
        a = ["edi_tenant_a", "order-v1", "Same-key_0"]
        b = ["edi_tenant_b", "order-v1", "Same-key_0"]
        c = ["edi_tenant_a", "order-v1", "c" * 64]
        d = ["edi_tenant_b", "order-v1", "d"]
        empty = {"delivery": [], "delivery_attempt": [], "ack": []}
        base = {"delivery": [a + ["transport_confirmed"], b + ["unknown"], c + ["queued"], d + ["unknown"]],
                "delivery_attempt": [a + [uid(1)], b + [uid(2)], d + [uid(3)]],
                "ack": [a + ["transport", True], a + ["business", False], b + ["functional", True]]}

        def compare(name, tables, valid=True):
            self.compare(name, "suppression", tables, lambda: suppression.project(tables), valid)

        compare("empty inventory", empty)
        compare("tenant-scoped delivery keys and sorted holds", base)
        compare("order of rows does not change results", {k: rows[::-1] for k, rows in base.items()})
        compare("same logical ID when attempt UUIDs change", base | {
            "delivery_attempt": [a + [uid(2)], b + [uid(1)], d + [uid(4)]]})
        compare("non-transport ACK acceptance does not determine suppression", base | {
            "ack": [a + ["transport", True], a + ["business", True], b + ["functional", False]]})

        valid_states = {("queued", False, None), ("unknown", True, None), ("transport_confirmed", True, True)}
        for state, attempted, accepted in product(("queued", "unknown", "transport_confirmed"),
                                                   (False, True), (None, False, True)):
            compare(f"state={state} attempted={attempted} transport={accepted}", {
                "delivery": [a + [state]],
                "delivery_attempt": [a + [uid(1)]] if attempted else [],
                "ack": [a + ["transport", accepted]] if accepted is not None else [],
            }, (state, attempted, accepted) in valid_states)

        for name, changes in (
            ("duplicate delivery key with same state", {"delivery": base["delivery"] + [base["delivery"][0]]}),
            ("duplicate delivery key with another state", {"delivery": base["delivery"] + [a + ["unknown"]]}),
            ("duplicate attempt for one delivery", {"delivery_attempt": base["delivery_attempt"] + [b + [uid(6)]]}),
            ("attempt ID reused across tenants", {"delivery_attempt": [a + [uid(1)], b + [uid(1)], d + [uid(3)]]}),
            ("attempt for absent key", {"delivery_attempt": base["delivery_attempt"] + [
                [*a[:2], "absent", uid(7)]]}),
            ("valid-looking but all-zero attempt", {"delivery_attempt": [a + [uid(0)], *base["delivery_attempt"][1:]]}),
            ("uppercase attempt ID", {"delivery_attempt": [a + [uid(15).upper()], *base["delivery_attempt"][1:]]}),
            ("malformed attempt ID shape", {"delivery_attempt": [a + [uid(1).replace("-", "")], *base["delivery_attempt"][1:]]}),
            ("attempt ID is not a string", {"delivery_attempt": [a + [19], *base["delivery_attempt"][1:]]}),
            ("acknowledgment without attempt", {"ack": base["ack"] + [c + ["business", True]]}),
            ("duplicate acknowledgment kind", {"ack": base["ack"] + [a + ["transport", False]]}),
            ("unknown acknowledgment kind", {"ack": base["ack"] + [b + ["network", True]]}),
            ("non-boolean acknowledgment", {"ack": [a + ["transport", 1]]}),
            ("null acknowledgment", {"ack": [a + ["transport", None]]}),
            ("sending must be rejected", {"delivery": [a + ["sending"], *base["delivery"][1:]]}),
            ("nonstring delivery state", {"delivery": [a + [True], *base["delivery"][1:]]}),
            ("key outside tenant scope", {"delivery": [["tenant_c", *a[1:], "queued"]]}),
            ("attempt outside agreement scope", {"delivery_attempt": [[a[0], "order-v2", a[2], uid(1)]]}),
            ("acknowledgment outside agreement scope", {"ack": [[a[0], "order-v2", a[2], "transport", True]]}),
            ("row is not an array", {"delivery": [dict(tenant=a[0], agreement=a[1], key=a[2], state="queued")]}),
            ("wrong attempt row width", {"delivery_attempt": [a]}),
            ("wrong acknowledgment row width", {"ack": [a + ["transport", True, 1]]}),
            ("table must be a list", {"delivery": {}}),
            ("unexpected table", {"source": []}),
        ):
            compare(name, base | changes, False)
        compare("missing table", {"delivery": [], "ack": []}, False)
        compare("same count but different table name", {"delivery": [], "ack": [], "attempts": []}, False)
        for key in ("", "k" * 65, "contains space", 'quote"', "otherwise-é", 7):
            compare(f"invalid message key {key!r}", empty | {"delivery": [[*a[:2], key, "queued"]]}, False)

        keys = [[*a[:2], f"bounded-{i}"] for i in range(64)]
        queued = [key + ["queued"] for key in keys]
        compare("delivery table at 64 rows", empty | {"delivery": queued})
        compare("delivery table at 65 rows", empty | {"delivery": [*queued, c + ["queued"]]}, False)
        attempted = {"delivery": [key + ["unknown"] for key in keys],
                     "delivery_attempt": [key + [uid(i)] for i, key in enumerate(keys, 1)], "ack": []}
        compare("attempt table at 64 rows", attempted)
        compare("attempt table at 65 rows", attempted | {
            "delivery_attempt": [*attempted["delivery_attempt"], c + [uid(65)]]}, False)
        acked = attempted | {"ack": [key + ["functional", bool(i % 2)] for i, key in enumerate(keys)]}
        compare("acknowledgment table at 64 rows", acked)
        compare("acknowledgment table at 65 rows", acked | {"ack": [*acked["ack"], keys[0] + ["business", False]]}, False)

    def verify_vectors(self, proof_names, marker, project=lambda x: x):
        lean = os.environ.get("LEAN_BIN", "lean")
        result = subprocess.run([lean, "--version"], cwd=SPEC, text=True, capture_output=True, check=True, timeout=20)
        self.assertRegex(result.stdout, r"Lean \(version 4\.19\.0,")
        proofs = [f"LocalRecovery.{name}" for name in proof_names]
        result = subprocess.run(
            [lean, "-DwarningAsError=true", "--stdin"], cwd=SPEC, text=True, capture_output=True, timeout=90,
            input=(SPEC / "LocalRecovery.lean").read_text(encoding="utf-8") +
            "".join(f"\n#print axioms {name}\n" for name in proofs),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.splitlines(), [f"'{name}' does not depend on any axioms" for name in proofs])
        result = subprocess.run(
            [lean, "--run", "LocalRecovery.lean"], cwd=SPEC, text=True, capture_output=True, timeout=90,
            input="".join(f"{encoded(query)}\n" for _, query, _ in self.vectors),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        outputs = result.stdout.splitlines()
        self.assertEqual(len(outputs), len(self.vectors), result.stdout + result.stderr)
        for (name, query, expected), answer in zip(self.vectors, outputs, strict=True):
            with self.subTest(mode=query["mode"], case=name):
                self.assertEqual(project(json.loads(answer)), expected)
        print(f"Lean/Python: {len(outputs)} matched {marker} vectors.")

    def test_offline_recovery_verifiers_match_lean(self):
        self.vectors = []
        self.recovery_cases()
        self.derive_cases()
        with TemporaryDirectory(prefix=".lean-recovery-", dir=ROOT / "tests") as directory:
            self.approval_cases(Path(directory))
        self.watch_cases()
        self.qualification_cases()
        self.paired_data_cases()
        self.verify_vectors(RECOVERY_PROOFS, "recovery evidence")

    def test_sql_suppression_projection_matches_lean(self):
        def compare_digests(frames):
            if frames is None:
                return None

            def digests(field):
                return sorted(hashlib.sha256(frame.encode("ascii")).hexdigest() for frame in frames[field])

            return {"heldUnknownDeliveries": digests("held"), "retainedConfirmedDeliveries": digests("retained")}

        self.vectors = []
        self.suppression_cases()
        self.verify_vectors(SUPPRESSION_PROOFS, "SQL suppression projection", compare_digests)


if __name__ == "__main__":
    unittest.main()
