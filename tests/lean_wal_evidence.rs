#[path = "lean_support/python.rs"]
mod lean_python;

#[test]
#[ignore = "requires Python 3.11+ and Lean 4.19.0"]
fn lean_wal_evidence_matches_python() {
    lean_python::compare(
        "tests/test_lean_wal_evidence.py",
        "LeanWalEvidenceComparison.test_offline_wal_evidence_matches_lean",
        "R12 WAL evidence",
    );
}
