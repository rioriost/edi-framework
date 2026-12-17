#!/usr/bin/env python3
"""Unit tests for quality/shared_helpers.py and quality/check_quality_gates.py."""

from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from quality.check_quality_gates import (  # noqa: E402
    GateResult,
    build_evidence_manifest,
    check_clone_disposition_and_independence,
    check_invariants_traceability,
    check_rule1_tautological_assertions,
    check_rule2_silent_exceptions,
    check_rule3_rust_non_test_safety,
    check_rule4_stale_names_and_paths,
    check_rule5_github_actions_pinning,
    check_rust_production_source,
    check_silent_exceptions_in_python_source,
    check_tautological_assertions_in_text,
    check_workflow_pinning_in_text,
    validate_evidence_manifest_dict,
    verified_invariants,
)
from quality.run_quality_gates import duplication_report  # noqa: E402
from quality.shared_helpers import (  # noqa: E402
    atomic_write_json,
    canonical_json_bytes,
    loads_strict_json,
    require_non_empty_str,
    same_arm_id,
    sha256_hex,
    utc_now,
)


class SharedHelpersTests(unittest.TestCase):
    def test_utc_now_and_same_arm_id(self) -> None:
        stamp = utc_now()
        self.assertEqual(len(stamp), 20)
        self.assertTrue(stamp.endswith("Z"))
        self.assertTrue(
            same_arm_id(
                "/Subscriptions/ABC/ResourceGroups/rg-1/",
                "/subscriptions/abc/resourcegroups/rg-1",
            )
        )
        self.assertFalse(same_arm_id("/subscriptions/abc", "/subscriptions/def"))

    def test_strict_json_rejects_duplicate_keys_and_non_finite_constants(self) -> None:
        parsed = loads_strict_json('{"b": 2, "a": 1}')
        self.assertEqual(parsed, {"a": 1, "b": 2})
        self.assertEqual(canonical_json_bytes(parsed), b'{"a":1,"b":2}')
        self.assertEqual(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        with self.assertRaises(ValueError):
            loads_strict_json('{"a": 1, "a": 2}')
        with self.assertRaises(ValueError):
            loads_strict_json('{"a": NaN}')

    def test_require_non_empty_str_and_atomic_write_json(self) -> None:
        self.assertEqual(require_non_empty_str({"field": "ok"}, "field"), "ok")
        with self.assertRaises(ValueError):
            require_non_empty_str({"field": "   "}, "field")
        with tempfile.TemporaryDirectory() as tmp:
            target = pathlib.Path(tmp) / "nested" / "out.json"
            digest = atomic_write_json(target, {"status": "verified", "count": 3})
            self.assertEqual(len(digest), 64)
            reloaded = loads_strict_json(target.read_text(encoding="utf-8"))
            self.assertEqual(reloaded, {"count": 3, "status": "verified"})


class AntiPatternRulesTests(unittest.TestCase):
    def test_rule1_detects_rust_and_python_tautological_assertions(self) -> None:
        rust_bad = """
        #[test]
        fn bad() {
            let x = 42;
            assert!(true);
            assert_eq!(x, x);
        }
        """
        errs_rs = check_tautological_assertions_in_text(rust_bad, "sample.rs", "rust")
        self.assertEqual(len(errs_rs), 2)

        py_bad = """
def test_bad(self):
    assert True
    assert val == val
    self.assertTrue(True)
    self.assertEqual(result, result)
"""
        errs_py = check_tautological_assertions_in_text(py_bad, "sample.py", "python")
        self.assertEqual(len(errs_py), 4)

    def test_rule2_detects_silent_exception_swallowing_and_allows_fail_closed_exit(self) -> None:
        silent_code = """
def swallow():
    try:
        do_work()
    except Exception:
        pass
    return 0
"""
        errs = check_silent_exceptions_in_python_source(silent_code, "swallow.py")
        self.assertEqual(len(errs), 1)

        fail_closed_cli = """
def main():
    step = "init"
    try:
        run()
        return 0
    except (Exception, KeyboardInterrupt):
        pass
    emit_error(step)
    return 1
"""
        errs_ok = check_silent_exceptions_in_python_source(fail_closed_cli, "cli.py")
        self.assertEqual(errs_ok, [])

    def test_rule3_detects_unwrap_expect_and_unjustified_allow_in_production_rust(self) -> None:
        rust_code = """
#[allow(clippy::all)]
pub fn bad_fn(x: Option<i32>) -> i32 {
    let a = x.unwrap();
    let b = x.expect("boom");
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn allowed_in_test() {
        let v = Some(1).unwrap();
        assert_eq!(v, 1);
    }
}
"""
        errs = check_rust_production_source(rust_code, "src/bad.rs")
        self.assertEqual(len(errs), 4)

        clean_code = """
#[allow(clippy::result_large_err, reason = "returns structured MDN with error")]
pub fn clean_fn(x: Option<i32>) -> i32 {
    x.unwrap_or(0)
}
"""
        self.assertEqual(check_rust_production_source(clean_code, "src/clean.rs"), [])

    def test_rule5_detects_unpinned_github_actions(self) -> None:
        wf_bad = """
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
"""
        errs = check_workflow_pinning_in_text(wf_bad, ".github/workflows/bad.yml")
        self.assertEqual(len(errs), 2)

        wf_good = """
jobs:
  build:
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
"""
        self.assertEqual(
            check_workflow_pinning_in_text(wf_good, ".github/workflows/good.yml"), []
        )

    def test_repository_passes_all_quality_gates_and_manifest_validation(self) -> None:
        self.assertEqual(check_rule1_tautological_assertions(REPO_ROOT), [])
        self.assertEqual(check_rule2_silent_exceptions(REPO_ROOT), [])
        self.assertEqual(check_rule3_rust_non_test_safety(REPO_ROOT), [])
        self.assertEqual(check_rule4_stale_names_and_paths(REPO_ROOT), [])
        self.assertEqual(check_rule5_github_actions_pinning(REPO_ROOT), [])
        self.assertEqual(check_clone_disposition_and_independence(REPO_ROOT), [])
        self.assertEqual(check_invariants_traceability(REPO_ROOT), [])

        manifest = build_evidence_manifest(REPO_ROOT, mode="pr", gate_results=[])
        self.assertEqual(manifest["invariants_verified"], [])
        self.assertEqual(validate_evidence_manifest_dict(manifest, REPO_ROOT), [])
        manifest["invariants_verified"] = ["INV-08"]
        self.assertTrue(validate_evidence_manifest_dict(manifest, REPO_ROOT))

    def test_invariant_evidence_requires_every_check_and_clean_provenance(self) -> None:
        results: list[GateResult] = [
            {"gate_id": gate, "command": ["test"], "status": "passed", "summary": "exit 0", "log_sha256": "0" * 64}
            for gate in ("postgres_trace", "tlc_liveness", "tlc_no_settlement")
        ]
        self.assertNotIn("INV-08", verified_invariants(REPO_ROOT, results[:-1], dirty=False))
        self.assertIn("INV-08", verified_invariants(REPO_ROOT, results, dirty=False))
        self.assertEqual(verified_invariants(REPO_ROOT, results, dirty=True), [])
        results[-1]["status"] = "failed"
        self.assertNotIn("INV-08", verified_invariants(REPO_ROOT, results, dirty=False))
        results[-1]["status"] = "skipped"
        self.assertNotIn("INV-08", verified_invariants(REPO_ROOT, results, dirty=False))

    def test_clone_gate_rejects_missing_locations_and_expired_or_non_independent_verdicts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "labs").mkdir()
            (root / "labs/oracle.py").write_text("from quality import shared_helpers\n")
            atomic_write_json(root / "quality/clone-disposition.json", {
                "repository": "rioriost/edi-framework",
                "component_classifications": [{"path": "labs", "role": "independent_verifier"}],
                "clone_dispositions": [{
                    "cluster_id": "CLONE-TEST",
                    "disposition": "deferred",
                    "rationale": "Test non-existent product location and independence.",
                    "review_by": "2000-01-01",
                    "locations": ["labs/oracle.py", "src/missing.rs"],
                }],
            })
            errors = check_clone_disposition_and_independence(root)
            self.assertEqual(len(errors), 3)
            self.assertTrue(any("missing or invalid location src/missing.rs" in error for error in errors))
            self.assertTrue(any("is expired" in error for error in errors))
            self.assertTrue(any("independent verifier must not import `quality.shared_helpers`" in error for error in errors))

    def test_duplication_counts_unique_added_lines_at_the_exact_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            atomic_write_json(root / ".jscpd.json", {"path": ["src"], "ignore": []})
            source = root / "src/order.rs"
            source.parent.mkdir()
            source.write_text("existing\n" * 30)
            subprocess.run(["git", "init", "-q", "-b", "main"], cwd=root, check=True)
            subprocess.run(["git", "add", "--", "src/order.rs"], cwd=root, check=True)
            base = subprocess.check_output(["git", "write-tree"], cwd=root, text=True).strip()
            source.write_text("existing\n" * 30 + "added\n" * 90)
            (root / "src/untracked.rs").write_text("new\n" * 10)
            report = root / "report.json"
            first = {"name": "src/order.rs", "start": 20, "end": 33}
            old = {"name": "src/order.rs", "start": 1, "end": 14}
            clone = {"firstFile": first, "secondFile": old}
            atomic_write_json(report, {"duplicates": [clone, clone]})
            passed, summary = duplication_report(root, base, report)
            self.assertTrue(passed, summary)
            self.assertIn("3/100 lines", summary)
            first["end"] = 34
            atomic_write_json(report, {"duplicates": [clone]})
            passed, summary = duplication_report(root, base, report)
            self.assertFalse(passed, summary)
            self.assertIn("4/100 lines", summary)


if __name__ == "__main__":
    unittest.main()
