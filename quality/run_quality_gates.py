"""Run the release-independent PR or nightly checks and keep their execution evidence."""

from __future__ import annotations

import argparse
import fnmatch
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

from quality.check_quality_gates import (
    REPO_ROOT,
    GateResult,
    build_evidence_manifest,
    evidence_checkout,
    validate_evidence_manifest_dict,
)
from quality.lean_gate import CAPACITY_CLAIM_TEST, LEAN_GATES, check_lean_log, execution_name, runtime_test_arguments
from quality.shared_helpers import atomic_write_json, loads_strict_json, sha256_hex

FUZZ_NIGHTLY = "nightly-2026-05-01"
TLC_SHA256 = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
DUPLICATION_LIMIT_PERCENT = 3
MUTATION_TARGET = (
    r"\b(record_ack|start_retry|request_resend|evaluate_capacity_benchmark"
    r"|benchmark_offer_count|benchmark_cell_balance|validate_capacity_benchmark_plan)\b"
)


def git_diff_lines(root: Path, base: str) -> dict[str, set[int]]:
    # --no-renames gives moved code the same check as other additions.
    diff = subprocess.check_output(
        ["git", "-c", "core.quotePath=false", "diff", "--no-ext-diff", "--no-renames",
         "--no-color", "--unified=0", base, "--"],
        cwd=root,
        text=True,
    )
    changed: dict[str, set[int]] = {}
    current = None
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            current = None
        elif line.startswith("+++ b/"):
            current = line.removeprefix("+++ b/").removesuffix("\t")
        elif line.startswith('+++ "'):
            filename = shlex.split(line)[1]
            current = filename.removeprefix("b/")
        elif current is not None and (match := re.match(r"@@ .* \+(\d+)(?:,(\d+))? @@", line)):
            start = int(match[1])
            length = int(match[2]) if match[2] is not None else 1
            changed.setdefault(current, set()).update(range(start, start + length))
    untracked = subprocess.check_output(
        ["git", "ls-files", "--others", "--exclude-standard", "-z"], cwd=root, text=True
    )
    for path in filter(None, untracked.split("\0")):
        file = root / path
        if file.is_file() and not file.is_symlink():
            changed[path] = set(range(1, len(file.read_bytes().splitlines()) + 1))
    return changed


def eligible_source(path: str, folders: list[str], ignore: list[str]) -> bool:
    return (
        Path(path).suffix in {".rs", ".py", ".sql", ".sh"}
        and any(path.startswith(folder + "/") for folder in folders)
        and not any(
            fnmatch.fnmatchcase(path, pattern) or fnmatch.fnmatchcase("/" + path, pattern)
            for pattern in ignore
        )
    )


def duplication_report(root: Path, base: str, report_path: Path) -> tuple[bool, str]:
    report = loads_strict_json(report_path.read_bytes())
    config = loads_strict_json((root / ".jscpd.json").read_bytes())
    changed = {
        path: lines for path, lines in git_diff_lines(root, base).items()
        if eligible_source(path, config["path"], config["ignore"])
    }
    duplicates: dict[str, set[int]] = {}
    for clone in report["duplicates"]:
        for side in ("firstFile", "secondFile"):
            match = clone[side]
            path = Path(match["name"]).as_posix()
            if path in changed:
                duplicates.setdefault(path, set()).update(
                    changed[path].intersection(range(match["start"], match["end"] + 1))
                )
    total = sum(map(len, changed.values()))
    duplicated = sum(map(len, duplicates.values()))
    percent = duplicated * 100 / total if total else 0
    files = ", ".join(f"{path}={len(lines)}" for path, lines in sorted(duplicates.items()) if lines)
    return (
        duplicated * 100 <= DUPLICATION_LIMIT_PERCENT * total,
        f"diff {base}: {duplicated}/{total} lines duplicated ({percent:.2f}%; "
        f"limit {DUPLICATION_LIMIT_PERCENT}%); {files or 'no overlaps'}",
    )


def mutation_report(output: Path) -> tuple[bool, str]:
    report = loads_strict_json((output / "mutants.out/outcomes.json").read_bytes())
    caught = report["caught"]
    missed = report["missed"]
    timeouts = report["timeout"]
    measured = caught + missed + timeouts
    score = caught * 100 / measured if measured else 0
    return (
        measured > 0 and timeouts == 0 and caught * 100 >= 80 * measured,
        f"{caught}/{measured} killed ({score:.2f}%; target 80%); "
        f"{timeouts} timed out, {report['unviable']} unviable",
    )


def formal_command(jar: Path, out: Path, config: str, module: str) -> list[str]:
    return [
        "java", "-Xmx1g", "-cp", str(jar), "tlc2.TLC", "-workers", "2",
        "-metadir", str(out / (config + "-states")), "-config", f"spec/tla/{config}.cfg",
        f"spec/tla/{module}.tla",
    ]


def is_expected_no_settlement_counterexample(code: int, text: str) -> bool:
    if code != 13 or '"sending"' not in text:
        return False
    return (
        "Temporal property AcceptedReachesOutcome was violated." in text
        or "Error: Temporal properties were violated." in text
    )


def run(mode: str, output: Path, base: str) -> int:
    root = REPO_ROOT
    checkout_at_start = evidence_checkout(root)
    output.mkdir(parents=True, exist_ok=False)
    results: list[GateResult] = []

    def check(gate_id: str, command: list[str], *, cwd: Path = root, environment: dict[str, str] | None = None) -> None:
        log = output / f"{gate_id}.log"
        print(f"==> {gate_id}: {shlex.join(command)}", flush=True)
        status = "failed"
        with log.open("wb") as stream:
            try:
                started = subprocess.run(
                    command, cwd=cwd, env=environment, check=False, stdout=stream, stderr=subprocess.STDOUT
                )
                code = started.returncode
                summary = f"exit {code}"
                if gate_id == "tlc_no_settlement":
                    text = log.read_text(encoding="utf-8")
                    if is_expected_no_settlement_counterexample(code, text):
                        status, summary = "passed", "expected liveness counterexample"
                elif gate_id == "mutation" and code in {0, 2}:
                    passed, summary = mutation_report(output)
                    status = "passed" if passed else "failed"
                elif gate_id == "duplication" and code == 0:
                    passed, summary = duplication_report(root, base, output / "jscpd/jscpd-report.json")
                    status = "passed" if passed else "failed"
                elif gate_id in LEAN_GATES and code == 0:
                    errors = check_lean_log(gate_id, log.read_text(encoding="utf-8"))
                    status = "failed" if errors else "passed"
                    summary = "; ".join(errors) if errors else "required Lean evidence complete"
                elif code == 0:
                    status = "passed"
            except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
                summary = f"could not complete required check: {exc}"
            stream.write(f"\n{summary}\n".encode())
        print(f"GATE {gate_id}: {status.upper()} ({summary})", flush=True)
        if status != "passed":
            print(log.read_text(encoding="utf-8", errors="replace")[-6_000:], file=sys.stderr)
        results.append({
            "gate_id": gate_id, "command": command, "status": status,
            "summary": summary, "log_sha256": sha256_hex(log.read_bytes()),
        })

    python = [sys.executable, "-B"]
    check("fmt", ["cargo", "fmt", "--all", "--", "--check"])
    check("clippy", ["cargo", "clippy", "--locked", "--all-targets", "--all-features", "--", "-D", "warnings"])
    check("rust_tests", ["cargo", "test", "--locked", "--all-features"])
    check("static", [*python, "-m", "quality.check_quality_gates"])
    check("quality_tests", [*python, "-m", "unittest", "quality/test_quality_gates.py"])
    check("ruff", ["ruff", "check", "quality/"])
    check("duplication", ["jscpd", "--config", ".jscpd.json", "--threshold", "100",
                          "--output", str(output / "jscpd")])

    check("fuzz_dependencies", ["cargo", f"+{FUZZ_NIGHTLY}", "fetch", "--locked",
                                "--manifest-path", "fuzz/Cargo.toml"])
    if results[-1]["status"] == "passed":
        fuzz_env = {**os.environ, "CARGO_NET_OFFLINE": "true"}
        for target in ("edifact_orders", "x12_850"):
            corpus = output / f"{target}-corpus"
            corpus.mkdir()
            check(f"fuzz_{target}", [
                "cargo", f"+{FUZZ_NIGHTLY}", "fuzz", "run",
                "--target-dir", str(root / "target/quality-fuzz-build"), target,
                str(corpus), str(root / "fuzz" / "corpus" / target), "--",
                f"-max_total_time={15 if mode == 'pr' else 120}",
                "-max_len=20481", f"-artifact_prefix={corpus}/",
            ], environment=fuzz_env)

    lean_env = os.environ.copy()
    if "LEAN_BIN" not in lean_env and shutil.which("elan"):
        lean = subprocess.run(
            ["elan", "which", "lean"], cwd=root / "spec/lean", check=False,
            text=True, capture_output=True,
        )
        if lean.returncode == 0:
            lean_env["LEAN_BIN"] = lean.stdout.strip()
    check("lean_proofs", [*python, "-m", "quality.lean_gate"], environment=lean_env)
    check("lean_runtime_trace", ["cargo", "test", "--locked", *runtime_test_arguments(),
                                 "lean_", "--", "--ignored", "--show-output",
                                 "--skip", execution_name(CAPACITY_CLAIM_TEST)], environment=lean_env)

    if mode == "nightly":
        check("supply_chain", ["cargo", "deny", "--locked", "check"])
        check("typecheck", ["pyright", "quality"])
        check("rust_no_default_features", ["cargo", "test", "--locked", "--no-default-features"])
        # Resolve build output inside each mutation copy, even with a shared caller cache.
        mutation_env = {**os.environ, "CARGO_TARGET_DIR": "target", "CARGO_BUILD_BUILD_DIR": "target"}
        check("mutation", ["cargo", "mutants", "--cargo-arg=--locked",
                           "--cargo-test-arg=--test", "--cargo-test-arg=property_invariants",
                           "--file", "src/p4_protocol.rs", "--re", MUTATION_TARGET,
                           "--jobs", "2", "--output", str(output)], environment=mutation_env)

        check("postgres_trace", ["bash", "scripts/test-edi-local.sh", "--lean"], environment=lean_env)
        check("postgres_recovery", ["bash", "scripts/test-edi-local.sh", "--p3-recovery"])
        check("postgres_tenancy", ["bash", "scripts/test-edi-local.sh", "--tenancy-contract"])

        jar = Path(os.environ.get("TLA2TOOLS_JAR", "target/quality-tools/tla2tools.jar")).resolve()
        if not jar.is_file() or sha256_hex(jar.read_bytes()) != TLC_SHA256:
            print(f"Required pinned TLC jar missing or mismatched: {jar}", file=sys.stderr)
            check("tlc_prerequisite", [*python, "-c", "raise SystemExit('Pinned TLC jar missing or mismatched')"])
        else:
            check("tlc_safety", formal_command(jar, output, "LocalEdi", "LocalEdi"))
            check("tlc_liveness", formal_command(jar, output, "LocalEdiProgress", "LocalEdiProgress"))
            check("tlc_no_settlement", formal_command(jar, output, "LocalEdiNoSettlement", "LocalEdiProgress"))

    manifest = build_evidence_manifest(root, mode, results)
    if checkout_at_start != (manifest["git_commit"], manifest["git_tree_dirty"]):
        print("Checkout revision or dirty status changed while running quality gates.", file=sys.stderr)
        return 1
    if errors := validate_evidence_manifest_dict(manifest, root):
        print("\n".join(errors), file=sys.stderr)
        return 1
    atomic_write_json(output / "manifest.json", manifest)
    if mode == "nightly":
        scope = manifest["lean_scope"]
        if missing := set(scope["required"]) - set(scope["verified"]):
            print(f"Nightly release evidence is missing Lean contracts: {', '.join(sorted(missing))}", file=sys.stderr)
            return 1
    return int(any(result["status"] != "passed" for result in results))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--pr", dest="mode", action="store_const", const="pr")
    mode.add_argument("--nightly", dest="mode", action="store_const", const="nightly")
    parser.set_defaults(mode="pr")
    parser.add_argument("--evidence-dir", type=Path)
    parser.add_argument("--base", default="HEAD^", help="Git baseline for the incremental duplication check")
    args = parser.parse_args()
    base = subprocess.check_output(
        ["git", "rev-parse", "--verify", "--end-of-options", f"{args.base}^{{commit}}"],
        cwd=REPO_ROOT, text=True,
    ).strip()
    if args.evidence_dir is None:
        target = REPO_ROOT / "target"
        target.mkdir(exist_ok=True)
        args.evidence_dir = Path(tempfile.mkdtemp(prefix=f"quality-{args.mode}-", dir=target)) / "reports"
    output = args.evidence_dir.resolve()
    print(f"Quality evidence: {output}", flush=True)
    return run(args.mode, output, base)


if __name__ == "__main__":
    raise SystemExit(main())
