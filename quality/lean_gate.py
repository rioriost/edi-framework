"""Check named Lean contracts and their executed Rust/PostgreSQL conformance evidence."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import sys

PROOFS = {
    "LocalOrder.lean": {
        "amountOracle_eq_some_iff": """∀ q p amount : Int,
            amountOracle q p = some amount ↔ AmountBounds q p ∧ amount = q * p""",
        "amountOracle_total_bounds": """∀ q p amount : Int,
            amountOracle q p = some amount → 0 ≤ amount ∧ amount ≤ maxAmount""",
    },
    "LocalLedger.lean": {
        "put_preserves_other_tenant": """∀ (ledger : Ledger) (receipt : Receipt)
            (tenant other : Tenant) (message otherMessage : Message),
            tenant ≠ other →
            (put ledger receipt tenant message).get other otherMessage = ledger.get other otherMessage""",
        "duplicate_receive_preserves_state": """∀ (ledger : Ledger) tenant message (receipt : Receipt),
            ledger.get tenant message = some receipt →
            step ledger (.receive tenant message receipt.tag) = (.duplicate, ledger)""",
        "foreign_consume_preserves_state": """∀ (ledger : Ledger) tenant source message,
            tenant ≠ source → step ledger (.consume tenant message source) = (.wrongTenant, ledger)""",
        "offer_requires_applied": """∀ (ledger : Ledger) tenant message,
            isApplied (ledger.get tenant message) = false →
            step ledger (.offer tenant message) = (.noEvent, ledger)""",
        "occupied_business_key_rejects_apply": """∀ (ledger : Ledger) tenant message fence receipt,
            liveReceipt ledger tenant message fence = some receipt →
            isApplied (ledger.get tenant (sibling message)) = true →
            (step ledger (.applyClaim tenant message fence)).1 = .rejected ∧
            (step ledger (.applyClaim tenant message fence)).2.get tenant message =
                some { receipt with phase := .rejected fence }""",
        "live_apply_commits_bundle": """∀ (ledger : Ledger) tenant message fence receipt,
            liveReceipt ledger tenant message fence = some receipt →
            isApplied (ledger.get tenant (sibling message)) = false →
            (step ledger (.applyClaim tenant message fence)).1 = .applied ∧
            commitRows ((step ledger (.applyClaim tenant message fence)).2.get tenant message) =
                (1, 1, 1, 1)""",
        "abort_apply_preserves_state": """∀ (ledger : Ledger) tenant message fence,
            step ledger (.abortApply tenant message fence) = (.aborted, ledger)""",
        "no_live_fence_rejects_apply": """∀ (ledger : Ledger) tenant message fence,
            liveReceipt ledger tenant message fence = none →
            step ledger (.applyClaim tenant message fence) = (.stale, ledger)""",
        "unknown_delivery_cannot_restart": """∀ (ledger : Ledger) tenant message (receipt : Receipt),
            ledger.get tenant message = some receipt → receipt.delivery = .unknown →
            step ledger (.start tenant message) = (.noAttempt, ledger)""",
        "queued_delivery_settles": """∀ (ledger : Ledger) tenant message (receipt : Receipt)
            (outcome : TransportOutcome),
            ledger.get tenant message = some receipt → receipt.delivery = .queued →
            let started := (step ledger (.start tenant message)).2
            let settled := (step started (.finish tenant message outcome)).2
            (settled.get tenant message).map Receipt.delivery = some (settlementState outcome)""",
        "interrupted_sender_reaches_manual": """∀ (ledger : Ledger) tenant message (receipt : Receipt),
            ledger.get tenant message = some receipt → receipt.delivery = .sending →
            ((step ledger (.interrupt tenant message)).2.get tenant message).map Receipt.delivery =
                some .unknown""",
    },
    "LocalGovernance.lean": {
        "projection_applies_iff": """∀ (head event : Projection), classify head event = .applied ↔
            event.sequence = head.sequence + 1 ∧ event.version = head.version + 1""",
        "projection_retains_or_installs_provenance": """∀ (head event : Projection),
            (classify head event = .applied → project head event = event) ∧
            (classify head event ≠ .applied → project head event = head)""",
        "revoked_foreign_denied": """∀ (tombstoned granted : Bool),
            mayRead false tombstoned granted true = false""",
        "tombstoned_denied": """∀ (own granted revoked : Bool), mayRead own true granted revoked = false""",
        "approval_changes_version_iff": """∀ (current expected version : Nat)
            (reviewer validated pending : Bool),
            approve current expected reviewer validated pending = some version ↔
                (reviewer = true ∧ validated = true ∧ pending = true ∧ expected = current) ∧
                version = current + 1""",
        "copilot_writes_denied": """toolAllowed .mutate = false ∧ toolAllowed .route = false ∧
            toolAllowed .send = false""",
        "unavailable_advisory_skips": """∀ (openCircuit enoughBudget : Bool),
            (openCircuit = true ∨ enoughBudget = false) →
            advisory true true openCircuit enoughBudget = "unavailable" """,
    },
}

ORDER_TEST = "tests/local_edi.rs::lean_oracle_matches_rust_and_postgres"
LEDGER_TEST = "tests/local_edi/ledger_trace.rs::lean_ledger_trace_matches_postgres"
DELIVERY_TEST = "tests/local_edi/ledger_trace.rs::lean_delivery_trace_matches_postgres"
GRAPH_TEST = "tests/local_edi/governance_trace.rs::lean_graph_trace_matches_rust"
AI_TEST = "tests/local_edi/governance_trace.rs::lean_ai_trace_matches_rust"

TRACE_CASES = {
    ORDER_TEST: (
        r"Lean/Rust/SQL: ([1-9][0-9]{0,8}) exact persisted totals; ([1-9][0-9]{0,8}) rejected vectors\.", 111,
    ),
    LEDGER_TEST: (
        r"Lean/Rust/SQL: ([1-9][0-9]{0,8}) matched ledger transitions across four traces\.", 116,
    ),
    DELIVERY_TEST: (
        r"Lean/Rust/SQL: ([1-9][0-9]{0,8}) matched delivery transitions across four traces\.", 202,
    ),
    GRAPH_TEST: (r"Lean/Rust: ([1-9][0-9]{0,8}) matched graph vectors\.", 44),
    AI_TEST: (r"Lean/Rust: ([1-9][0-9]{0,8}) matched AI vectors\.", 70),
}

INVARIANT_COVERAGE = {
    "INV-01": ((
        "LocalLedger.put_preserves_other_tenant", "LocalLedger.foreign_consume_preserves_state",
    ), (LEDGER_TEST, DELIVERY_TEST)),
    "INV-02": ((
        "LocalLedger.duplicate_receive_preserves_state", "LocalLedger.occupied_business_key_rejects_apply",
    ), (LEDGER_TEST,)),
    "INV-03": ((
        "LocalLedger.live_apply_commits_bundle", "LocalLedger.abort_apply_preserves_state",
        "LocalLedger.offer_requires_applied",
    ), (LEDGER_TEST, DELIVERY_TEST)),
    "INV-04": ((
        "LocalLedger.no_live_fence_rejects_apply", "LocalLedger.unknown_delivery_cannot_restart",
    ), (LEDGER_TEST, DELIVERY_TEST)),
    "INV-05": ((
        "LocalOrder.amountOracle_eq_some_iff", "LocalOrder.amountOracle_total_bounds",
    ), (ORDER_TEST,)),
    "INV-06": ((
        "LocalGovernance.projection_applies_iff", "LocalGovernance.projection_retains_or_installs_provenance",
        "LocalGovernance.revoked_foreign_denied", "LocalGovernance.tombstoned_denied",
    ), (GRAPH_TEST,)),
    "INV-07": ((
        "LocalGovernance.approval_changes_version_iff", "LocalGovernance.copilot_writes_denied",
        "LocalGovernance.unavailable_advisory_skips",
    ), (AI_TEST,)),
    "INV-08": ((
        "LocalLedger.queued_delivery_settles", "LocalLedger.interrupted_sender_reaches_manual",
    ), (DELIVERY_TEST,)),
}
LEAN_GATES = {"lean_proofs", "postgres_trace"}


def proof_names() -> list[str]:
    return [f"{Path(file).stem}.{name}" for file, contracts in PROOFS.items() for name in contracts]


def check_proofs(spec_dir: Path, lean: str) -> None:
    version = subprocess.check_output([lean, "--version"], cwd=spec_dir, text=True)
    pinned = (spec_dir / "lean-toolchain").read_text(encoding="utf-8").strip().split(":v")[-1]
    if not version.startswith(f"Lean (version {pinned},"):
        raise ValueError(f"Lean {pinned} required; got {version.strip()}")
    print(version.strip(), flush=True)
    for file, contracts in PROOFS.items():
        module = Path(file).stem
        checks = [f"open {module}"]
        for name, statement in contracts.items():
            checks.extend([f"#check (@{module}.{name} : {statement})", f"#print axioms {module}.{name}"])
        source = (spec_dir / file).read_text(encoding="utf-8") + "\n" + "\n".join(checks) + "\n"
        result = subprocess.run(
            [lean, "-DwarningAsError=true", "--stdin"], cwd=spec_dir,
            input=source, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
        )
        print(result.stdout, end="", flush=True)
        result.check_returncode()
        lines = result.stdout.splitlines()
        for name in contracts:
            qualified = f"{module}.{name}"
            records = [line for line in lines if line.startswith(f"'{qualified}' ")]
            if records != [f"'{qualified}' does not depend on any axioms"]:
                raise ValueError(f"{qualified}: expected a proof with no axiom dependencies")
            print(f"Lean proof verified: {qualified}", flush=True)


def check_lean_log(gate_id: str, log: str) -> list[str]:
    lines = log.splitlines()
    if gate_id == "lean_proofs":
        return [
            f"missing or repeated Lean proof record: {name}" for name in proof_names()
            if lines.count(f"Lean proof verified: {name}") != 1
        ]
    errors: list[str] = []
    if gate_id == "postgres_trace":
        for source, (pattern, minimum) in TRACE_CASES.items():
            path, name = source.split("::")
            case = name if path == "tests/local_edi.rs" else f"{Path(path).stem}::{name}"
            if lines.count(f"test {case} ... ok") != 1:
                errors.append(f"missing or repeated passing Lean implementation test: {case}")
            matches = list(re.finditer(f"^{pattern}$", log, re.MULTILINE))
            if len(matches) != 1 or sum(map(int, matches[0].groups())) < minimum:
                errors.append(f"missing, repeated or insufficient Lean implementation comparisons: {case}")
    return errors


def main() -> int:
    try:
        check_proofs(Path(__file__).resolve().parents[1] / "spec/lean", os.environ.get("LEAN_BIN", "lean"))
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"Lean proof gate failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
