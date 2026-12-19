#[path = "lean_support/python.rs"]
mod lean_python;

#[test]
#[ignore = "requires Python 3.11+ and Lean 4.19.0"]
fn lean_audit_evidence_matches_python() {
    lean_python::compare(
        "tests/test_lean_audit_evidence.py",
        "LeanAuditEvidenceComparison.test_offline_verifiers_match_lean",
        "audit evidence",
    );
}
