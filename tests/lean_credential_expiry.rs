#[path = "lean_support/python.rs"]
mod lean_python;

#[test]
#[ignore = "requires Python 3.11+, OpenSSL 3+ and Lean 4.19.0"]
fn lean_credential_expiry_matches_python() {
    lean_python::compare(
        "tests/test_lean_credential_expiry.py",
        "LeanCredentialExpiryComparison.test_offline_checker_matches_lean",
        "credential expiry",
    );
}
