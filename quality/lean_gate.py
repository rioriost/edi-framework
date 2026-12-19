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
        "duplicate_receive_preserves_state": """∀ (ledger : Ledger) tenant message (receipt : Receipt),
            ledger.get tenant message = some receipt →
            step ledger (.receive tenant message receipt.tag) = (.duplicate, ledger)""",
        "foreign_consume_preserves_state": """∀ (ledger : Ledger) tenant source message,
            tenant ≠ source → step ledger (.consume tenant message source) = (.wrongTenant, ledger)""",
        "offer_requires_applied": """∀ (ledger : Ledger) tenant message,
            isApplied (ledger.get tenant message) = false →
            step ledger (.offer tenant message) = (.noEvent, ledger)""",
        "stale_apply_preserves_state": """∀ (ledger : Ledger) tenant message fence,
            (step ledger (.applyClaim tenant message fence)).1 = .stale →
            (step ledger (.applyClaim tenant message fence)).2 = ledger""",
        "unknown_delivery_cannot_restart": """∀ (ledger : Ledger) tenant message (receipt : Receipt),
            ledger.get tenant message = some receipt → receipt.delivery = .unknown →
            step ledger (.start tenant message) = (.noAttempt, ledger)""",
    },
}

# Minimum comparisons in the checked-in amount, ledger, and delivery corpora.
TRACE_CASES = {
    "lean_oracle_matches_rust_and_postgres": (
        r"Lean/Rust/SQL: ([1-9][0-9]{0,8}) exact persisted totals; ([1-9][0-9]{0,8}) rejected vectors\.", 111,
    ),
    "ledger_trace::lean_ledger_trace_matches_postgres": (
        r"Lean/Rust/SQL: ([1-9][0-9]{0,8}) matched ledger transitions across four traces\.", 116,
    ),
    "ledger_trace::lean_delivery_trace_matches_postgres": (
        r"Lean/Rust/SQL: ([1-9][0-9]{0,8}) matched delivery transitions across four traces\.", 202,
    ),
}
TRACE_LINKS = {
    "spec/lean/LocalOrder.lean": {"tests/local_edi.rs::lean_oracle_matches_rust_and_postgres"},
    "spec/lean/LocalLedger.lean": {
        "tests/local_edi/ledger_trace.rs::lean_ledger_trace_matches_postgres",
        "tests/local_edi/ledger_trace.rs::lean_delivery_trace_matches_postgres",
    },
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
        for case, (pattern, minimum) in TRACE_CASES.items():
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
