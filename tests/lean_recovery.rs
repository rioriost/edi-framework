#[path = "lean_support/python.rs"]
mod lean_python;

#[test]
#[ignore = "requires Python 3.11+ and Lean 4.19.0"]
fn lean_recovery_evidence_matches_python() {
    lean_python::compare(
        "tests/test_lean_recovery.py",
        "LeanRecoveryComparison.test_offline_recovery_verifiers_match_lean",
        "recovery evidence",
    );
}

#[test]
#[ignore = "requires Python 3.11+ and Lean 4.19.0"]
fn lean_sql_suppression_projection_matches_python() {
    lean_python::compare(
        "tests/test_lean_recovery.py",
        "LeanRecoveryComparison.test_sql_suppression_projection_matches_lean",
        "SQL suppression projection",
    );
}
