#!/usr/bin/env python3
"""Unit tests for quality/shared_helpers.py and quality/check_quality_gates.py."""

from __future__ import annotations

import pathlib
import subprocess
import sys
import tarfile
import tempfile
from typing import Any
import unittest
from unittest.mock import patch

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from quality.check_quality_gates import (  # noqa: E402
    LEAN_SCOPE,
    RELEASE_GATES,
    TRACEABILITY,
    GateResult,
    build_evidence_manifest,
    check_clone_disposition_and_independence,
    check_invariants_traceability,
    check_lean_traceability,
    check_rule1_tautological_assertions,
    check_rule2_silent_exceptions,
    check_rule3_rust_non_test_safety,
    check_rule4_stale_names_and_paths,
    check_rule5_github_actions_pinning,
    check_rust_production_source,
    check_silent_exceptions_in_python_source,
    check_tautological_assertions_in_text,
    check_workflow_pinning_in_text,
    measure_lean_scope,
    validate_evidence_manifest_dict,
    validate_release_evidence,
    verified_invariants,
)
from quality.lean_gate import (  # noqa: E402
    AI_TEST, GRAPH_TEST, RUNTIME_TRACE_CASES, check_lean_log, execution_name, proof_names,
)
from quality.package_framework_prerelease import package_prerelease  # noqa: E402
from quality.r12_wal_delta import summarize as summarize_wal  # noqa: E402
from quality.run_quality_gates import (  # noqa: E402
    duplication_report,
    is_expected_no_settlement_counterexample,
)
from quality.shared_helpers import (  # noqa: E402
    atomic_write_json,
    canonical_json_bytes,
    loads_strict_json,
    require_non_empty_str,
    same_arm_id,
    sha256_hex,
    utc_now,
)
from quality.sort_r12_logs import sort_logs  # noqa: E402

LEAN_TRACE_LOG = """test lean_oracle_matches_rust_and_postgres ... ok
test ledger_trace::lean_ledger_trace_matches_postgres ... ok
test ledger_trace::lean_delivery_trace_matches_postgres ... ok
test governance_trace::lean_graph_trace_matches_rust ... ok
test governance_trace::lean_ai_trace_matches_rust ... ok
Lean/Rust/SQL: 70 exact persisted totals; 41 rejected vectors.
Lean/Rust/SQL: 116 matched ledger transitions across four traces.
Lean/Rust/SQL: 202 matched delivery transitions across four traces.
Lean/Rust: 44 matched graph vectors.
Lean/Rust: 70 matched AI vectors.
test lean_capacity_worker_claim_scope_matches_postgres ... ok
Lean/PostgreSQL: 4 matched capacity worker claim cohorts.
"""
LEAN_RUNTIME_LOG = "\n".join(
    f"test {execution_name(test)} ... ok\nLean/Rust: {count} matched {name} vectors."
    for test, (name, count) in RUNTIME_TRACE_CASES.items()
)
NIGHTLY_LEAN_LOGS = {
    "lean_proofs": "\n".join(f"Lean proof verified: {name}" for name in proof_names()),
    "postgres_trace": LEAN_TRACE_LOG,
    "lean_runtime_trace": LEAN_RUNTIME_LOG,
}


def write_nightly_fixture(directory: pathlib.Path) -> dict[str, Any]:
    results: list[GateResult] = []
    for gate in sorted(RELEASE_GATES):
        log = NIGHTLY_LEAN_LOGS.get(gate, f"executed {gate}\n").encode()
        (directory / f"{gate}.log").write_bytes(log)
        results.append({
            "gate_id": gate, "command": ["test"], "status": "passed",
            "summary": "exit 0", "log_sha256": sha256_hex(log),
        })
    manifest = build_evidence_manifest(REPO_ROOT, mode="nightly", gate_results=results)
    atomic_write_json(directory / "manifest.json", manifest)
    return manifest


class FrameworkPrereleaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, text=True).strip()
        self.patch_checkout = self.enterContext(patch(
            "quality.check_quality_gates.evidence_checkout", return_value=(self.commit, False),
        ))
        self.root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.evidence = self.root / "nightly"
        self.evidence.mkdir()
        self.manifest = write_nightly_fixture(self.evidence)
        self.pin = sha256_hex((self.evidence / "manifest.json").read_bytes())
        self.output = self.root / "release"

    def test_packages_exact_source_and_pinned_logs_reproducibly(self) -> None:
        package_prerelease(REPO_ROOT, self.evidence, self.pin, self.output)
        metadata = loads_strict_json((self.output / "prerelease.json").read_bytes())
        self.assertEqual(metadata["source_commit"], self.commit)
        self.assertEqual(metadata["lean_scope"], self.manifest["lean_scope"])
        self.assertEqual(metadata["nightly_evidence"]["manifest_sha256"], self.pin)

        with tarfile.open(self.output / metadata["source_archive"]) as source, tarfile.open(
            self.output / metadata["nightly_evidence"]["bundle"],
        ) as evidence:
            self.assertEqual(source.pax_headers["comment"], self.commit)
            self.assertIn("edi-framework/README.md", source.getnames())
            self.assertNotIn("edi-framework/.git", source.getnames())
            self.assertEqual(set(evidence.getnames()), {"manifest.json", *(f"{gate}.log" for gate in RELEASE_GATES)})
            for entry in evidence:
                payload = evidence.extractfile(entry)
                assert payload is not None
                with payload:
                    self.assertEqual(payload.read(), (self.evidence / entry.name).read_bytes())

        lines = (self.output / "SHA256SUMS").read_text().splitlines()
        checksums = {name: digest for digest, name in (line.split("  ", 1) for line in lines)}
        self.assertEqual(set(checksums), {metadata["source_archive"], metadata["nightly_evidence"]["bundle"],
                                         "prerelease.json"})
        for name, expected in checksums.items():
            self.assertEqual(sha256_hex((self.output / name).read_bytes()), expected)
        with self.assertRaises(FileExistsError):
            package_prerelease(REPO_ROOT, self.evidence, self.pin, self.output)
        repeated = self.root / "repeated"
        package_prerelease(REPO_ROOT, self.evidence, self.pin, repeated)
        for name in (*checksums, "SHA256SUMS"):
            self.assertEqual((self.output / name).read_bytes(), (repeated / name).read_bytes())

    def test_rejects_unqualified_candidates_without_leaving_output(self) -> None:
        with self.assertRaisesRegex(ValueError, "SHA-256 does not match the release pin"):
            package_prerelease(REPO_ROOT, self.evidence, "0" * 64, self.output)
        self.patch_checkout.return_value = ("0" * 40, False)
        with self.assertRaisesRegex(ValueError, "git_commit does not match"):
            package_prerelease(REPO_ROOT, self.evidence, self.pin, self.output)
        self.patch_checkout.return_value = (self.commit, True)
        with self.assertRaisesRegex(ValueError, "git_tree_dirty does not match"):
            package_prerelease(REPO_ROOT, self.evidence, self.pin, self.output)
        self.patch_checkout.return_value = (self.commit, False)
        (self.evidence / "lean_proofs.log").write_bytes(b"tampered\n")
        with self.assertRaisesRegex(ValueError, "release gate log SHA-256 mismatch: lean_proofs"):
            package_prerelease(REPO_ROOT, self.evidence, self.pin, self.output)
        self.assertEqual(list(self.root.iterdir()), [self.evidence])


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


class R12LogSortTests(unittest.TestCase):
    def test_merges_by_decoded_ascii_tuple_without_rewriting_or_deduplicating(self) -> None:
        first = b'{\t"message":{"message_key":"B","tenant_id":"a"}}\r\n'
        same_key = b'{"message":{"tenant_id":"a","message_key":"\\u0042"}}\n'
        second = b'{"message":{"tenant_id":"a","message_key":"_A"}}'.ljust(4095) + b"\n"
        third = b'{"message":{"tenant_id":"a-1","message_key":"A"}}\n'
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            left, right, output = (root / name for name in ("left", "right", "output"))
            left.write_bytes(third + first)
            right.write_bytes(second + same_key)
            sort_logs(output, [left, right])
            self.assertEqual(output.read_bytes(), first + same_key + second + third)
            self.assertEqual(left.read_bytes(), third + first)
            self.assertEqual(right.read_bytes(), second + same_key)
            with self.assertRaises(FileExistsError):
                sort_logs(output, [left])
            self.assertEqual(output.read_bytes(), first + same_key + second + third)

    def test_rejects_malformed_rows_without_publishing_partial_output(self) -> None:
        valid = b'{"message":{"tenant_id":"a","message_key":"ok"}}'
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            source, output = root / "source", root / "output"
            for invalid in (b"{\n", valid, valid + b" " * 4096 + b"\n", valid.replace(b"ok", b"a b") + b"\n"):
                with self.subTest(invalid=invalid[:80]):
                    source.write_bytes(valid + b"\n" + invalid)
                    with self.assertRaisesRegex(ValueError, "source:2:"):
                        sort_logs(output, [source])
                    self.assertFalse(output.exists())
                    self.assertEqual(list(root.iterdir()), [source])


class R12WalDeltaTests(unittest.TestCase):
    start = 1_000_000
    end = 2_000_000
    last_commit = 2_100_000
    baseline: dict[str, object] = {
        "run_id": "test-run",
        "writer_id": "writer-a",
        "wal_timeline": "00000001",
        "sampled_unix_us": start - 100,
        "postmaster_started_unix_us": 10,
        "stats_reset_unix_us": None,
        "in_recovery": False,
        "wal_lsn": "0/FFFFFFF0",
        "wal_bytes": 1000,
        "wal_records": 10,
        "wal_fpi": 4,
    }

    def setUp(self) -> None:
        root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.samples = root / "wal.ndjson"
        self.queue = root / "queue.json"
        self.write_queue(self.end, self.last_commit)
        self.during = dict(self.baseline, sampled_unix_us=self.start)
        self.final = dict(
            self.baseline, sampled_unix_us=self.last_commit, wal_lsn="1/20", wal_bytes=2000, wal_records=13
        )

    def write_queue(self, end: int, last_commit: int) -> None:
        report = {
            "run_id": "test-run",
            "last_commit_unix_us": last_commit,
            "samples": [
                {"sampled_unix_us": self.start, "uncommitted": 0, "oldest_age_us": None},
                {"sampled_unix_us": end, "uncommitted": 1, "oldest_age_us": 100},
            ],
        }
        self.queue.write_bytes(canonical_json_bytes(report))

    def summarize(self, *rows: dict[str, object]) -> dict[str, str | int | None]:
        self.samples.write_bytes(b"".join(canonical_json_bytes(row) + b"\n" for row in rows))
        return summarize_wal(self.samples, self.queue)

    def test_computes_deltas_across_lsn_carry_and_allows_unchanged_counters(self) -> None:
        report = self.summarize(self.baseline, self.during, self.final)
        self.assertEqual(report["in_window_sample_count"], 1)
        self.assertEqual(report["wal_lsn_advance_bytes"], 48)
        self.assertEqual(report["wal_bytes_delta"], 1000)
        self.assertEqual(report["wal_records_delta"], 3)
        self.assertEqual(report["wal_fpi_delta"], 0)
        self.assertEqual(
            (report["first_sampled_unix_us"], report["last_sampled_unix_us"]),
            (self.start - 100, self.last_commit),
        )

    def test_rejects_discontinuities_even_when_first_and_last_samples_agree(self) -> None:
        for change, reason in [
            ({"run_id": "different-run"}, "run_id differs from the queue report"),
            ({"writer_id": "writer-b"}, "writer_id changed"),
            ({"wal_timeline": "00000002"}, "wal_timeline changed"),
            ({"postmaster_started_unix_us": 105}, "postmaster_started_unix_us changed"),
            ({"stats_reset_unix_us": 105}, "stats_reset_unix_us changed"),
            (
                {"in_recovery": True, "wal_timeline": None, "wal_lsn": None},
                "expected a sample from a writer, not a standby",
            ),
            ({"wal_bytes": 999}, "wal_bytes decreased"),
            ({"wal_lsn": "0/FFFFFFEF"}, "wal_lsn decreased"),
            ({"sampled_unix_us": self.start - 100}, "sample time did not advance"),
        ]:
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, rf"wal\.ndjson:2: {reason}"):
                self.summarize(self.baseline, self.during | change, self.final)

    def test_requires_samples_before_during_and_after_the_reconciled_run(self) -> None:
        at_end = dict(self.during, sampled_unix_us=self.end)
        for rows, reason in [
            ((self.during, self.final), "before the offer window"),
            ((self.baseline, at_end, self.final), "within the offer window"),
            ((self.baseline, self.during, at_end), "at or after both offer-window end and last commit"),
        ]:
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                self.summarize(*rows)

        self.write_queue(self.end, self.start + 1)
        with self.assertRaisesRegex(ValueError, "at or after both offer-window end and last commit"):
            self.summarize(self.baseline, self.during, dict(self.final, sampled_unix_us=self.end - 1))

    def test_rejects_nonconsecutive_queue_timestamps(self) -> None:
        self.write_queue(self.end + 1, self.last_commit)
        with self.assertRaisesRegex(ValueError, r"queue\.json: queue sample times must be consecutive seconds"):
            self.summarize(self.baseline, self.during, self.final)

    def test_rejects_incomplete_sample_line(self) -> None:
        row = canonical_json_bytes(self.baseline)
        self.samples.write_bytes(row + b"\n" + row)
        with self.assertRaisesRegex(ValueError, "expected a complete line"):
            summarize_wal(self.samples, self.queue)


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

    def test_manifest_rejects_missing_repeated_or_relabeled_artifacts(self) -> None:
        manifest = build_evidence_manifest(REPO_ROOT, mode="pr", gate_results=[])
        artifacts = manifest["artifacts"]
        source = next(item for item in artifacts if item["path"] == "src/bin/edi-collect-capacity.rs")
        cases = (
            ([item for item in artifacts if item != source], "missing required artifacts"),
            ([*artifacts, source], "duplicate artifact"),
            ([item | {"role": "formal_spec"} if item == source else item for item in artifacts], "must have role"),
            ([*artifacts, source | {"path": "README.md"}], "unexpected artifact"),
        )
        for changed, error in cases:
            with self.subTest(error=error):
                errors = validate_evidence_manifest_dict(manifest | {"artifacts": changed}, REPO_ROOT)
                self.assertTrue(any(error in message for message in errors), errors)

    def test_manifest_requires_new_implementation_paths_from_the_lean_scope(self) -> None:
        existing = build_evidence_manifest(REPO_ROOT, mode="pr", gate_results=[])
        path = "src/horizondb.rs"
        inventory_path = REPO_ROOT / LEAN_SCOPE
        inventory = loads_strict_json(inventory_path.read_bytes())
        inventory["contracts"]["database-connection"] = ["Database connection inputs", path]
        read_bytes = pathlib.Path.read_bytes

        def fixture_bytes(file: pathlib.Path) -> bytes:
            return canonical_json_bytes(inventory) if file == inventory_path else read_bytes(file)

        with patch.object(pathlib.Path, "read_bytes", fixture_bytes):
            changed = build_evidence_manifest(REPO_ROOT, mode="pr", gate_results=[])
            source = next(item for item in changed["artifacts"] if item["path"] == path)
            self.assertEqual(source["sha256"], sha256_hex((REPO_ROOT / path).read_bytes()))
            errors = validate_evidence_manifest_dict(changed | {"artifacts": existing["artifacts"]}, REPO_ROOT)
            self.assertIn(f"manifest is missing required artifacts: {path}", errors)

    def test_manifest_rejects_revision_and_dirty_status_mismatches(self) -> None:
        manifest = build_evidence_manifest(REPO_ROOT, mode="pr", gate_results=[])
        for field, changed in (("git_commit", "0" * 40), ("git_tree_dirty", not manifest["git_tree_dirty"])):
            with self.subTest(field=field):
                self.assertIn(
                    f"{field} does not match the verification checkout",
                    validate_evidence_manifest_dict(manifest | {field: changed}, REPO_ROOT),
                )

    def test_release_evidence_requires_pinned_complete_nightly_and_intact_logs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch(
            "quality.check_quality_gates.evidence_checkout", return_value=("a" * 40, False),
        ):
            directory = pathlib.Path(tmp)
            path = directory / "manifest.json"
            manifest = write_nightly_fixture(directory)
            results = manifest["gate_results"]
            lean_logs = NIGHTLY_LEAN_LOGS
            pin = sha256_hex(path.read_bytes())
            scope = manifest["lean_scope"]
            gaps = sorted(set(scope["required"]) - set(scope["verified"]))
            self.assertEqual(
                validate_release_evidence(directory, REPO_ROOT, pin),
                [f"release evidence is missing Lean contracts: {', '.join(gaps)}"] if gaps else [],
            )
            for gate, incomplete in (
                ("lean_proofs", lean_logs["lean_proofs"].replace("Lean proof verified: LocalGovernance.tombstoned_denied", "")),
                ("postgres_trace", LEAN_TRACE_LOG.replace("test governance_trace::lean_ai_trace_matches_rust ... ok", "")),
                ("postgres_trace", LEAN_TRACE_LOG.replace("44 matched graph", "43 matched graph")),
                ("lean_runtime_trace", LEAN_RUNTIME_LOG.replace("282 matched capacity", "281 matched capacity")),
            ):
                with self.subTest(incomplete=gate):
                    (directory / f"{gate}.log").write_text(incomplete, encoding="utf-8")
                    modified = [
                        r | {"log_sha256": sha256_hex(incomplete)} if r["gate_id"] == gate else r
                        for r in results
                    ]
                    atomic_write_json(path, manifest | {"gate_results": modified})
                    errors = validate_release_evidence(directory, REPO_ROOT, sha256_hex(path.read_bytes()))
                    self.assertTrue(any("missing" in error and "Lean" in error for error in errors), errors)
                    (directory / f"{gate}.log").write_text(lean_logs[gate], encoding="utf-8")
            for changed, error in (
                ({"mode": "pr"}, "requires nightly"),
                ({"mode": ["nightly"]}, "invalid mode"),
                ({"tool_versions": {}}, "tool_versions must be a non-empty object"),
                ({"gate_results": [r for r in results if r["gate_id"] != "mutation"]}, "missing release gates: mutation"),
                ({"lean_scope": {"required": [], "verified": []}}, "lean_scope does not match"),
                ({"gate_results": [
                    r | {"status": "skipped"} if r["gate_id"] == "mutation" else r for r in results
                ]}, "did not pass: mutation"),
            ):
                with self.subTest(error=error):
                    atomic_write_json(path, manifest | changed)
                    self.assertTrue(any(
                        error in message for message in
                        validate_release_evidence(directory, REPO_ROOT, sha256_hex(path.read_bytes()))
                    ))
            self.assertIn(
                "manifest.json SHA-256 does not match the release pin",
                validate_release_evidence(directory, REPO_ROOT, pin),
            )
            atomic_write_json(path, manifest)
            (directory / "fmt.log").unlink()
            (directory / "mutation.log").write_bytes(b"changed log\n")
            errors = validate_release_evidence(directory, REPO_ROOT, pin)
            self.assertTrue(any("could not read release gate log fmt" in message for message in errors), errors)
            self.assertIn("release gate log SHA-256 mismatch: mutation", errors)

    def test_lean_implementation_evidence_rejects_unexercised_or_repeated_traces(self) -> None:
        self.assertEqual(check_lean_log("postgres_trace", LEAN_TRACE_LOG), [])
        self.assertEqual(check_lean_log("lean_runtime_trace", LEAN_RUNTIME_LOG), [])
        for incomplete in (
            LEAN_TRACE_LOG.replace("70 exact", "0 exact"),
            LEAN_TRACE_LOG.replace("116 matched", "115 matched"),
            LEAN_TRACE_LOG.replace("70 matched AI", "69 matched AI"),
            LEAN_TRACE_LOG.replace("4 matched capacity worker claim", "3 matched capacity worker claim"),
            LEAN_TRACE_LOG + LEAN_TRACE_LOG,
        ):
            with self.subTest(incomplete=incomplete):
                self.assertTrue(check_lean_log("postgres_trace", incomplete))

    def test_lean_scope_counts_runtime_and_ledger_coverage_separately(self) -> None:
        self.assertEqual(check_lean_traceability(REPO_ROOT), [])
        results: list[GateResult] = [
            {"gate_id": gate, "command": ["test"], "status": "passed", "summary": "exit 0", "log_sha256": "0" * 64}
            for gate in ("lean_proofs", "lean_runtime_trace", "postgres_trace")
        ]
        runtime_only = measure_lean_scope(REPO_ROOT, results[:-1], dirty=False)
        self.assertIn("capacity-qualification", runtime_only["verified"])
        self.assertNotIn("INV-01", runtime_only["verified"])
        self.assertNotIn("capacity-worker-claims", runtime_only["verified"])
        scope = measure_lean_scope(REPO_ROOT, results, dirty=False)
        self.assertIn("INV-01", scope["verified"])
        self.assertEqual(measure_lean_scope(REPO_ROOT, results, dirty=True)["verified"], [])
        with patch.dict("quality.check_quality_gates.RUNTIME_COVERAGE"):
            from quality.check_quality_gates import RUNTIME_COVERAGE

            del RUNTIME_COVERAGE["capacity-qualification"]
            missing = measure_lean_scope(REPO_ROOT, results, dirty=False)
            self.assertEqual(missing["required"], scope["required"])
            self.assertNotIn("capacity-qualification", missing["verified"])

    def test_no_settlement_counterexample_accepts_supported_tlc_log_formats(self) -> None:
        old_format = 'Temporal property AcceptedReachesOutcome was violated.\ntransport |-> "sending"'
        new_format = 'Error: Temporal properties were violated.\ntransport |-> "sending"'
        self.assertTrue(is_expected_no_settlement_counterexample(13, old_format))
        self.assertTrue(is_expected_no_settlement_counterexample(13, new_format))
        self.assertFalse(is_expected_no_settlement_counterexample(0, new_format))
        self.assertFalse(is_expected_no_settlement_counterexample(13, '"settled"'))

    def test_invariant_evidence_requires_every_check_and_clean_provenance(self) -> None:
        results: list[GateResult] = [
            {"gate_id": gate, "command": ["test"], "status": "passed", "summary": "exit 0", "log_sha256": "0" * 64}
            for gate in ("lean_proofs", "postgres_trace", "tlc_liveness", "tlc_no_settlement")
        ]
        self.assertNotIn("INV-08", verified_invariants(REPO_ROOT, results[1:], dirty=False))
        self.assertNotIn("INV-08", verified_invariants(REPO_ROOT, results[:-1], dirty=False))
        self.assertIn("INV-08", verified_invariants(REPO_ROOT, results, dirty=False))
        self.assertEqual(verified_invariants(REPO_ROOT, results, dirty=True), [])
        results[-1]["status"] = "failed"
        self.assertNotIn("INV-08", verified_invariants(REPO_ROOT, results, dirty=False))
        results[-1]["status"] = "skipped"
        self.assertNotIn("INV-08", verified_invariants(REPO_ROOT, results, dirty=False))

    def test_invariant_traceability_rejects_missing_or_misassigned_lean_evidence(self) -> None:
        trace_path = REPO_ROOT / TRACEABILITY
        original = trace_path.read_bytes()
        read_text = pathlib.Path.read_text
        for field, entries, expected in (
            ("lean_proofs", [], "INV-06: must declare its exact required Lean theorems"),
            ("test_cases", [AI_TEST], "INV-06: must cite its exact required Lean implementation traces"),
            ("test_cases", [GRAPH_TEST, AI_TEST], "INV-06: must cite its exact required Lean implementation traces"),
        ):
            with self.subTest(field=field, entries=entries):
                data = loads_strict_json(original)
                graph = next(inv for inv in data["invariants"] if inv["id"] == "INV-06")
                graph[field] = entries
                fixture = canonical_json_bytes(data).decode("utf-8")

                def read_fixture(path: pathlib.Path, *args, text: str = fixture, **kwargs) -> str:
                    return text if path == trace_path else read_text(path, *args, **kwargs)

                with patch.object(pathlib.Path, "read_text", read_fixture):
                    self.assertIn(expected, check_invariants_traceability(REPO_ROOT))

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
