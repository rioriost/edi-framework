#!/usr/bin/env python3
"""Engineering Quality Gate checker and evidence manifest generator for edi-framework.

Implements Section 04, Section 05, and Section 06 of docs/edi-framework-quality-plan.html:
  - Rule 1: Tautological Assertion Ban (Rust & Python tests)
  - Rule 2: Silent Exception Swallowing Ban (Python AST)
  - Rule 3: Unjustified unwrap()/expect()/#[allow(...)] Ban in Non-Test Rust (src/)
  - Rule 4: Stale Repository Name / Broken Path / Evidence Manifest Schema Validator
  - Rule 5: GitHub Actions Unpinned Third-Party Action Ban (.github/workflows/*.yml)
  - Clone Disposition & Verifier Independence Audit (quality/clone-disposition.json)
  - Invariant & Requirement Traceability Audit (quality/invariants-traceability.json)
"""

from __future__ import annotations

import argparse
import ast
from datetime import UTC, date, datetime
import os
import pathlib
import re
import subprocess
import sys
from typing import Any, TypedDict

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from quality.lean_gate import (  # noqa: E402
    CORE_TRACE_CASES,
    INVARIANT_COVERAGE,
    INVARIANT_LEAN_GATES,
    LEAN_GATES,
    POSTGRES_COVERAGE,
    POSTGRES_EXTRA_TRACES,
    PROOFS,
    RUNTIME_COVERAGE,
    RUNTIME_LEAN_GATES,
    RUNTIME_TRACE_CASES,
    TRACE_CASES,
    check_lean_log,
    proof_names,
)
from quality.shared_helpers import (  # noqa: E402
    loads_strict_json,
    require_non_empty_str,
    sha256_hex,
    utc_now,
)

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
UTC_ISO_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
ISO_DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
TRACEABILITY = pathlib.Path("quality/invariants-traceability.json")
LEAN_SCOPE = pathlib.Path("quality/lean-scope.json")
LEAN_CONTRACT_ID = re.compile(r"(?:INV-0[1-8]|[a-z]+[a-z0-9]*(?:-[a-z0-9]+)+)")
TRACE_GATES = {
    "rust_tests", "lean_proofs", "postgres_trace", "postgres_recovery", "postgres_tenancy",
    "tlc_safety", "tlc_liveness", "tlc_no_settlement", "lean_runtime_trace",
}
RELEASE_GATES = TRACE_GATES | {
    "fmt", "clippy", "static", "quality_tests", "ruff", "duplication",
    "fuzz_dependencies", "fuzz_edifact_orders", "fuzz_x12_850", "supply_chain",
    "typecheck", "rust_no_default_features", "mutation",
}


class GateResult(TypedDict):
    gate_id: str
    command: list[str]
    status: str
    summary: str
    log_sha256: str


def iter_python_files(root: pathlib.Path) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for path in sorted(root.rglob("*.py")):
        if any(part in {".git", "target", "__pycache__", ".venv", "venv"} for part in path.parts):
            continue
        files.append(path)
    return files


def iter_rust_files(root: pathlib.Path) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for path in sorted(root.rglob("*.rs")):
        if any(part in {".git", "target"} for part in path.parts):
            continue
        files.append(path)
    return files


# ---------------------------------------------------------------------------
# Rule 1: Tautological Assertion Ban (Rust & Python tests)
# ---------------------------------------------------------------------------

RUST_TAUTOLOGY_PATTERNS = [
    re.compile(r"\bassert!\s*\(\s*true\s*(?:,|\))"),
    re.compile(r"\bassert!\s*\(\s*!false\s*(?:,|\))"),
    re.compile(r"\bassert_eq!\s*\(\s*([A-Za-z0-9_.\[\]]+)\s*,\s*\1\s*(?:,|\))"),
]


def check_tautological_assertions_in_text(source: str, filename: str, language: str) -> list[str]:
    errors: list[str] = []
    if language == "rust":
        for idx, line in enumerate(source.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("//"):
                continue
            for pat in RUST_TAUTOLOGY_PATTERNS:
                if pat.search(stripped):
                    errors.append(f"{filename}:{idx}: tautological Rust assertion: {stripped}")
    elif language == "python":
        tree = ast.parse(source, filename=filename)
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                if isinstance(node.test, ast.Constant) and node.test.value is True:
                    errors.append(f"{filename}:{node.lineno}: tautological Python `assert True`")
                elif (
                    isinstance(node.test, ast.Compare)
                    and len(node.test.ops) == 1
                    and isinstance(node.test.ops[0], (ast.Eq, ast.Is))
                    and len(node.test.comparators) == 1
                    and ast.dump(node.test.left) == ast.dump(node.test.comparators[0])
                ):
                    errors.append(
                        f"{filename}:{node.lineno}: tautological Python equality assertion"
                    )
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                if attr == "assertTrue" and node.args:
                    first = node.args[0]
                    if isinstance(first, ast.Constant) and first.value is True:
                        errors.append(
                            f"{filename}:{node.lineno}: tautological unittest `assertTrue(True)`"
                        )
                elif attr in {"assertEqual", "assertIs"} and len(node.args) >= 2:
                    if ast.dump(node.args[0]) == ast.dump(node.args[1]):
                        errors.append(
                            f"{filename}:{node.lineno}: tautological unittest `{attr}(x, x)`"
                        )
    return errors


def check_rule1_tautological_assertions(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    for rs_path in iter_rust_files(root):
        rel = rs_path.relative_to(root).as_posix()
        text = rs_path.read_text(encoding="utf-8")
        errors.extend(check_tautological_assertions_in_text(text, rel, "rust"))
    for py_path in iter_python_files(root):
        rel = py_path.relative_to(root).as_posix()
        text = py_path.read_text(encoding="utf-8")
        errors.extend(check_tautological_assertions_in_text(text, rel, "python"))
    return errors


# ---------------------------------------------------------------------------
# Rule 2: Silent Exception Swallowing Ban (Python AST)
# ---------------------------------------------------------------------------

BROAD_EXCEPTION_NAMES = {"Exception", "BaseException"}


def _handler_catches_broad_exception(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return True
    if isinstance(handler.type, ast.Name):
        return handler.type.id in BROAD_EXCEPTION_NAMES
    if isinstance(handler.type, ast.Tuple):
        return any(
            isinstance(elt, ast.Name) and elt.id in BROAD_EXCEPTION_NAMES
            for elt in handler.type.elts
        )
    return False


def _stmt_is_noop(stmt: ast.stmt) -> bool:
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
        return True
    return False


def _try_falls_through_to_Explicit_error_return(
    parent_body: list[ast.stmt], try_index: int
) -> bool:
    """Returns True if the try block always returns on success and the statements
    immediately following the try block emit an error and return a non-zero exit code.
    """
    try_stmt = parent_body[try_index]
    if not isinstance(try_stmt, ast.Try) or not try_stmt.body:
        return False
    if not isinstance(try_stmt.body[-1], (ast.Return, ast.Raise)):
        return False
    remaining = parent_body[try_index + 1 :]
    if not remaining:
        return False
    last_stmt = remaining[-1]
    if isinstance(last_stmt, ast.Return) and isinstance(last_stmt.value, ast.Constant):
        return isinstance(last_stmt.value.value, int) and last_stmt.value.value != 0
    if isinstance(last_stmt, ast.Raise):
        return True
    return False


def check_silent_exceptions_in_python_source(source: str, filename: str) -> list[str]:
    errors: list[str] = []
    tree = ast.parse(source, filename=filename)

    def scan_body(body: list[ast.stmt]) -> None:
        for idx, stmt in enumerate(body):
            if isinstance(stmt, ast.Try):
                falls_through_to_error = _try_falls_through_to_Explicit_error_return(body, idx)
                for handler in stmt.handlers:
                    if _handler_catches_broad_exception(handler) and all(
                        _stmt_is_noop(s) for s in handler.body
                    ):
                        if not falls_through_to_error:
                            exc_desc = ast.unparse(handler.type) if handler.type else "bare except"
                            errors.append(
                                f"{filename}:{handler.lineno}: silent broad exception swallowing ({exc_desc}: pass)"
                            )
                    scan_body(handler.body)
                scan_body(stmt.body)
                scan_body(stmt.orelse)
                scan_body(stmt.finalbody)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                scan_body(stmt.body)
            elif isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While)):
                scan_body(stmt.body)
                scan_body(stmt.orelse)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                scan_body(stmt.body)

    scan_body(tree.body)
    return errors


def check_rule2_silent_exceptions(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    for py_path in iter_python_files(root):
        rel = py_path.relative_to(root).as_posix()
        text = py_path.read_text(encoding="utf-8")
        errors.extend(check_silent_exceptions_in_python_source(text, rel))
    return errors


# ---------------------------------------------------------------------------
# Rule 3: Unjustified unwrap()/expect()/#[allow(...)] Ban in Non-Test Rust
# ---------------------------------------------------------------------------

ALLOW_ATTR_RE = re.compile(r"#\s*\[\s*allow\s*\(([^]]*)\)\s*\]", re.MULTILINE | re.DOTALL)
UNWRAP_CALL_RE = re.compile(r"\.unwrap\s*\(")
EXPECT_CALL_RE = re.compile(r"\.expect\s*\(")


def strip_rust_comments_and_strings(source: str) -> str:
    """Replaces string literals and comments with spaces while preserving line breaks."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        if source.startswith("//", i):
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
        elif source.startswith("/*", i):
            out.append("  ")
            i += 2
            while i < n and not source.startswith("*/", i):
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            if i < n:
                out.append("  ")
                i += 2
        elif source[i] == '"':
            out.append('"')
            i += 1
            while i < n and source[i] != '"':
                if source[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if source[i] == "\n" else " ")
                    i += 1
            if i < n:
                out.append('"')
                i += 1
        else:
            out.append(source[i])
            i += 1
    return "".join(out)


def check_rust_production_source(source: str, filename: str) -> list[str]:
    errors: list[str] = []
    prod_part = source.split("#[cfg(test)]", 1)[0]
    sanitized = strip_rust_comments_and_strings(prod_part)

    for match in UNWRAP_CALL_RE.finditer(sanitized):
        lineno = sanitized.count("\n", 0, match.start()) + 1
        errors.append(f"{filename}:{lineno}: forbidden `.unwrap()` in non-test Rust code")

    for match in EXPECT_CALL_RE.finditer(sanitized):
        lineno = sanitized.count("\n", 0, match.start()) + 1
        errors.append(f"{filename}:{lineno}: forbidden `.expect()` in non-test Rust code")

    for match in ALLOW_ATTR_RE.finditer(prod_part):
        lineno = prod_part.count("\n", 0, match.start()) + 1
        inner = match.group(1)
        if "clippy::all" in inner or re.search(r"\bwarnings\b", inner):
            errors.append(
                f"{filename}:{lineno}: blanket `#[allow(clippy::all)]` or `#[allow(warnings)]` is forbidden"
            )
        if "reason" not in inner:
            errors.append(
                f"{filename}:{lineno}: `#[allow(...)]` in non-test Rust code must include `reason = \"...\"`"
            )
    return errors


def check_rule3_rust_non_test_safety(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    src_dir = root / "src"
    for rs_path in iter_rust_files(src_dir):
        if rs_path.name == "tests.rs" or "tests" in rs_path.parts:
            continue
        rel = rs_path.relative_to(root).as_posix()
        text = rs_path.read_text(encoding="utf-8")
        errors.extend(check_rust_production_source(text, rel))
    return errors


# ---------------------------------------------------------------------------
# Rule 4: Stale Repo Name / Path Drift & Evidence Manifest Schema Validator
# ---------------------------------------------------------------------------

STALE_REPO_TOKEN = "edi-" + "sample"


def check_rule4_stale_names_and_paths(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    scan_targets = [
        root / "Cargo.toml",
        root / "HANDOFF.md",
        root / "README.md",
        root / "pyproject.toml",
        root / "deny.toml",
        root / ".jscpd.json",
    ]
    scan_targets.extend(sorted((root / ".github" / "workflows").glob("*.yml")))
    scan_targets.extend(sorted((root / "scripts").glob("*.sh")))

    for path in scan_targets:
        if not path.exists():
            continue
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        for idx, line in enumerate(text.splitlines(), start=1):
            if STALE_REPO_TOKEN in line:
                errors.append(
                    f"{rel}:{idx}: stale repository name `{STALE_REPO_TOKEN}` found; expected `edi-framework`"
                )
    return errors


def evidence_checkout(root: pathlib.Path) -> tuple[str, bool]:
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    dirty = bool(subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=normal"], cwd=root))
    return revision, dirty


def validate_evidence_manifest_dict(manifest: dict[str, Any], root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    required_keys = {
        "schema_version",
        "repository",
        "git_commit",
        "git_tree_dirty",
        "generated_at",
        "mode",
        "tool_versions",
        "gate_results",
        "invariants_verified",
        "lean_scope",
        "artifacts",
    }
    missing = required_keys - set(manifest.keys())
    extra = set(manifest.keys()) - required_keys
    if missing:
        errors.append(f"evidence manifest missing required keys: {sorted(missing)}")
        return errors
    if extra:
        errors.append(f"evidence manifest has unexpected keys: {sorted(extra)}")

    if manifest["schema_version"] != "2.1":
        errors.append(f"invalid schema_version: {manifest['schema_version']!r}")
    if manifest["repository"] != "rioriost/edi-framework":
        errors.append(f"invalid repository: {manifest['repository']!r}")
    checkout_commit, checkout_dirty = evidence_checkout(root)
    if not isinstance(manifest["git_commit"], str) or not SHA40_RE.fullmatch(manifest["git_commit"]):
        errors.append(f"invalid 40-hex git_commit: {manifest['git_commit']!r}")
    elif manifest["git_commit"] != checkout_commit:
        errors.append("git_commit does not match the verification checkout")
    if not isinstance(manifest["git_tree_dirty"], bool):
        errors.append("git_tree_dirty must be a boolean")
    elif manifest["git_tree_dirty"] != checkout_dirty:
        errors.append("git_tree_dirty does not match the verification checkout")
    if not isinstance(manifest["generated_at"], str) or not UTC_ISO_RE.match(
        manifest["generated_at"]
    ):
        errors.append(f"invalid UTC timestamp generated_at: {manifest['generated_at']!r}")
    if manifest["mode"] not in ("pr", "nightly"):
        errors.append(f"invalid mode: {manifest['mode']!r}")
    versions = manifest["tool_versions"]
    if not isinstance(versions, dict) or not versions or not all(
        isinstance(version, str) and version.strip() for version in versions.values()
    ):
        errors.append("tool_versions must be a non-empty object of version strings")

    results = manifest["gate_results"]
    if not isinstance(results, list):
        errors.append("gate_results must be a list")
    else:
        ids = set()
        for result in results:
            if (
                not isinstance(result, dict)
                or set(result) != {"gate_id", "command", "status", "summary", "log_sha256"}
                or result["status"] not in ("passed", "failed", "skipped")
                or not isinstance(result.get("gate_id"), str)
                or not result["gate_id"].strip()
                or not isinstance(result.get("command"), list)
                or not result["command"]
                or not all(isinstance(arg, str) for arg in result["command"])
                or not isinstance(result["summary"], str)
                or not result["summary"].strip()
                or not SHA64_RE.fullmatch(str(result.get("log_sha256")))
                or result["gate_id"] in ids
            ):
                errors.append(f"invalid or duplicate gate result: {result!r}")
            else:
                ids.add(result["gate_id"])
        if not errors and manifest["invariants_verified"] != verified_invariants(
            root, results, manifest["git_tree_dirty"]
        ):
            errors.append("invariants_verified does not match successful execution evidence")
        if not errors:
            try:
                measured_scope = measure_lean_scope(root, results, manifest["git_tree_dirty"])
            except (OSError, ValueError) as exc:
                errors.append(f"invalid Lean eligibility inventory: {exc}")
            else:
                if manifest["lean_scope"] != measured_scope:
                    errors.append("lean_scope does not match required and executed contract coverage")

    artifacts = manifest.get("artifacts", [])
    if not isinstance(artifacts, list) or not artifacts:
        errors.append("artifacts must be a non-empty list")
    else:
        tracked = dict(TRACKED_EVIDENCE_ARTIFACTS)
        seen = set()
        for item in artifacts:
            if not isinstance(item, dict) or set(item) != {"path", "sha256", "byte_length", "role"}:
                errors.append("manifest artifact has invalid fields")
                continue
            path_str = item["path"]
            if not isinstance(path_str, str) or path_str not in tracked:
                errors.append(f"manifest has unexpected artifact: {path_str!r}")
                continue
            if path_str in seen:
                errors.append(f"manifest has duplicate artifact: {path_str}")
                continue
            seen.add(path_str)
            if item["role"] != tracked[path_str]:
                errors.append(f"manifest artifact {path_str} must have role {tracked[path_str]}")
            sha_str = item["sha256"]
            length = item["byte_length"]
            if not isinstance(sha_str, str) or not SHA64_RE.fullmatch(sha_str):
                errors.append(f"manifest artifact {path_str} has invalid sha256: {sha_str!r}")
                continue
            if type(length) is not int or length < 1:
                errors.append(f"manifest artifact {path_str} has invalid byte_length: {length!r}")
                continue
            full_path = root / path_str
            if not full_path.is_file():
                errors.append(f"manifest artifact path does not exist: {path_str}")
                continue
            actual_bytes = full_path.read_bytes()
            actual_sha = sha256_hex(actual_bytes)
            if sha_str != actual_sha:
                errors.append(
                    f"manifest artifact {path_str} sha256 mismatch: expected {actual_sha}, got {sha_str}"
                )
            if length != len(actual_bytes):
                errors.append(
                    f"manifest artifact {path_str} byte_length mismatch: expected {len(actual_bytes)}, got {length}"
                )
        if missing_artifacts := set(tracked) - seen:
            errors.append(f"manifest is missing required artifacts: {', '.join(sorted(missing_artifacts))}")
    return errors


def validate_release_evidence(
    evidence_dir: pathlib.Path, root: pathlib.Path, manifest_sha256: str,
) -> list[str]:
    if not SHA64_RE.fullmatch(manifest_sha256):
        return ["expected a pinned lowercase SHA-256 of manifest.json"]
    try:
        raw = (evidence_dir / "manifest.json").read_bytes()
        if sha256_hex(raw) != manifest_sha256:
            return ["manifest.json SHA-256 does not match the release pin"]
        manifest = loads_strict_json(raw)
    except (OSError, ValueError) as exc:
        return [f"could not read release evidence manifest: {exc}"]
    if not isinstance(manifest, dict):
        return ["release evidence manifest must be a JSON object"]
    if errors := validate_evidence_manifest_dict(manifest, root):
        return errors
    if manifest["mode"] != "nightly" or manifest["git_tree_dirty"]:
        return ["release evidence requires nightly mode on a clean checkout"]

    errors.extend(check_invariants_traceability(root))
    errors.extend(check_lean_traceability(root))
    gates = {result["gate_id"]: result for result in manifest["gate_results"]}
    missing, unexpected = RELEASE_GATES - gates.keys(), gates.keys() - RELEASE_GATES
    if missing:
        errors.append(f"missing release gates: {', '.join(sorted(missing))}")
    if unexpected:
        errors.append(f"unexpected release gates: {', '.join(sorted(unexpected))}")
    for gate_id in sorted(RELEASE_GATES & gates.keys()):
        result = gates[gate_id]
        if result["status"] != "passed":
            errors.append(f"release gate did not pass: {gate_id} ({result['status']})")
        try:
            log = (evidence_dir / f"{gate_id}.log").read_bytes()
        except OSError as exc:
            errors.append(f"could not read release gate log {gate_id}: {exc}")
        else:
            if sha256_hex(log) != result["log_sha256"]:
                errors.append(f"release gate log SHA-256 mismatch: {gate_id}")
            elif gate_id in LEAN_GATES and result["status"] == "passed":
                errors.extend(check_lean_log(gate_id, log.decode(encoding="utf-8", errors="replace")))
    scope = manifest["lean_scope"]
    if missing_contracts := set(scope["required"]) - set(scope["verified"]):
        errors.append(f"release evidence is missing Lean contracts: {', '.join(sorted(missing_contracts))}")
    return errors


# ---------------------------------------------------------------------------
# Rule 5: GitHub Actions Unpinned Third-Party Action Ban
# ---------------------------------------------------------------------------

USES_LINE_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")


def check_workflow_pinning_in_text(source: str, filename: str) -> list[str]:
    errors: list[str] = []
    for idx, line in enumerate(source.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        match = USES_LINE_RE.match(line)
        if not match:
            continue
        target = match.group(1).strip().strip("'\"")
        if target.startswith("./") or target.startswith("docker://"):
            continue
        if "@" not in target:
            errors.append(f"{filename}:{idx}: GitHub Action `{target}` is missing `@<40-char-sha>`")
            continue
        _, ref = target.rsplit("@", 1)
        if not SHA40_RE.match(ref):
            errors.append(
                f"{filename}:{idx}: GitHub Action `{target}` must be pinned to a 40-char commit SHA, not `{ref}`"
            )
    return errors


def check_rule5_github_actions_pinning(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    workflows_dir = root / ".github" / "workflows"
    for wf in sorted(workflows_dir.glob("*.yml")):
        rel = wf.relative_to(root).as_posix()
        text = wf.read_text(encoding="utf-8")
        errors.extend(check_workflow_pinning_in_text(text, rel))
    return errors


# ---------------------------------------------------------------------------
# Phase 02 Gate: Clone Disposition & Verifier Independence Audit
# ---------------------------------------------------------------------------


def check_clone_disposition_and_independence(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    disp_path = root / "quality" / "clone-disposition.json"
    if not disp_path.is_file():
        return ["quality/clone-disposition.json is missing"]

    data = loads_strict_json(disp_path.read_text(encoding="utf-8"))
    if data.get("repository") != "rioriost/edi-framework":
        errors.append("clone-disposition.json repository must be rioriost/edi-framework")

    dispositions = data.get("clone_dispositions", [])
    if not dispositions:
        errors.append("clone-disposition.json must contain non-empty clone_dispositions")

    components = data.get("component_classifications", [])
    if not components:
        errors.append("clone-disposition.json must classify components")
    independent = []
    today = datetime.now(UTC).date()
    for component in components:
        component_path = root / component["path"]
        if not component_path.exists() or not component_path.resolve().is_relative_to(root.resolve()):
            errors.append(f"missing or invalid classified component: {component['path']}")
        elif component["role"] == "independent_verifier":
            independent.append(component_path)

    seen = set()
    for entry in dispositions:
        cid = entry.get("cluster_id", "<unknown>")
        if cid in seen:
            errors.append(f"duplicate clone cluster {cid}")
        seen.add(cid)
        disp = entry.get("disposition")
        if disp not in {"consolidated", "intentional_independent", "deferred"}:
            errors.append(f"cluster {cid}: invalid disposition {disp!r}")
        locations = entry.get("locations", [])
        if len(locations) < 2 or len(set(locations)) != len(locations):
            errors.append(f"cluster {cid}: expected at least two distinct locations")
        for location in locations:
            candidate = root / location
            if not candidate.is_file() or not candidate.resolve().is_relative_to(root.resolve()):
                errors.append(f"cluster {cid}: missing or invalid location {location}")
        try:
            require_non_empty_str(entry, "rationale")
            review_by = require_non_empty_str(entry, "review_by")
            if not ISO_DATE_RE.match(review_by):
                errors.append(f"cluster {cid}: review_by {review_by!r} must be YYYY-MM-DD")
            else:
                y, m, d = (int(part) for part in review_by.split("-"))
                if date(y, m, d) < today:
                    errors.append(f"cluster {cid}: review_by {review_by} is expired")
        except ValueError as exc:
            errors.append(str(exc))

    for component_path in independent:
        candidates = iter_python_files(component_path) if component_path.is_dir() else [component_path]
        for py_path in candidates:
            if py_path.suffix != ".py":
                continue
            rel = py_path.relative_to(root).as_posix()
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    modules = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    modules = [node.module, *(f"{node.module}.{alias.name}" for alias in node.names)]
                else:
                    continue
                for module in modules:
                    if module == "src" or module.startswith("src.") or module == "quality.shared_helpers":
                        errors.append(
                            f"{rel}:{node.lineno}: independent verifier must not import `{module}`"
                        )
                        break
    return errors


# ---------------------------------------------------------------------------
# Phase 04 Gate: Invariants & Requirements Traceability Audit
# ---------------------------------------------------------------------------


def check_invariants_traceability(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    trace_path = root / TRACEABILITY
    if not trace_path.is_file():
        return ["quality/invariants-traceability.json is missing"]

    data = loads_strict_json(trace_path.read_text(encoding="utf-8"))
    if data.get("design") != "docs/horizondb-edi-design.md":
        errors.append("traceability must cite the canonical design")
    expected_inv = {f"INV-0{i}" for i in range(1, 9)}
    if set(INVARIANT_COVERAGE) != expected_inv:
        errors.append("Lean coverage policy must cover all eight canonical invariants")
    if {case for _, cases in INVARIANT_COVERAGE.values() for case in cases} != set(CORE_TRACE_CASES):
        errors.append("Lean coverage policy and executable trace inventory differ")

    seen_inv: set[str] = set()
    for inv in data.get("invariants", []):
        inv_id = inv.get("id", "")
        if inv_id in seen_inv:
            errors.append(f"duplicate invariant {inv_id}")
        seen_inv.add(inv_id)
        groups = inv.get("evidence_gates", [])
        if not groups or not set(groups) <= TRACE_GATES:
            errors.append(f"{inv_id}: missing or unknown evidence gates {groups}")
        for list_key in (
            "formal_specs",
            "rust_implementations",
            "sql_and_verifiers",
        ):
            paths = inv.get(list_key, [])
            if list_key == "rust_implementations" and not paths:
                errors.append(f"{inv_id}: `{list_key}` must not be empty")
            for rel_path in paths:
                if not (root / rel_path).is_file():
                    errors.append(f"{inv_id}: traced path `{rel_path}` does not exist")
        cases = inv.get("test_cases", [])
        if not cases:
            errors.append(f"{inv_id}: test_cases must name an executable test")
        for case in cases:
            path, separator, function = case.partition("::")
            test_path = root / path
            if not separator or not function or not test_path.is_file() or not re.search(
                rf"\bfn\s+{re.escape(function)}\s*\(", test_path.read_text(encoding="utf-8")
            ):
                errors.append(f"{inv_id}: cannot locate test `{case}`")
        if coverage := INVARIANT_COVERAGE.get(inv_id):
            required_proofs, required_cases = coverage
            declared_proofs = inv.get("lean_proofs", [])
            if sorted(declared_proofs) != sorted(required_proofs):
                errors.append(f"{inv_id}: must declare its exact required Lean theorems")
            lean_specs = {path for path in inv.get("formal_specs", []) if path.endswith(".lean")}
            required_specs = {f"spec/lean/{name.split('.')[0]}.lean" for name in required_proofs}
            if lean_specs != required_specs:
                errors.append(f"{inv_id}: must cite its required Lean specification files")
            lean_cases = [case for case in cases if case in TRACE_CASES]
            if sorted(lean_cases) != sorted(required_cases):
                errors.append(f"{inv_id}: must cite its exact required Lean implementation traces")
            if not INVARIANT_LEAN_GATES <= set(groups):
                errors.append(f"{inv_id}: Lean requires both proof and implementation trace gates")

    if seen_inv != expected_inv:
        errors.append(
            f"invariants-traceability.json must define INV-01..INV-08; got {sorted(seen_inv)}"
        )

    reqs = data.get("requirements", [])
    seen_reqs: set[str] = set()
    for req in reqs:
        req_id = req.get("id", "")
        if req_id in seen_reqs:
            errors.append(f"duplicate requirement {req_id}")
        seen_reqs.add(req_id)
        if not req.get("invariants") or not set(req["invariants"]) <= expected_inv:
            errors.append(f"{req_id}: missing or unknown invariant")
        for key in ("implementation", "test"):
            rel_path = req.get(key, "")
            if not rel_path or not (root / rel_path).is_file():
                errors.append(f"{req_id}: `{key}` path `{rel_path}` does not exist")
    expected_reqs = {f"R{i:02d}" for i in range(1, 19)}
    if seen_reqs != expected_reqs:
        errors.append(
            f"invariants-traceability.json must define R01..R18; got {sorted(seen_reqs)}"
        )
    return errors


def read_lean_contracts(root: pathlib.Path) -> set[str]:
    inventory: Any = loads_strict_json((root / LEAN_SCOPE).read_bytes())
    if not isinstance(inventory, dict) or set(inventory) != {"contracts", "external_evidence"}:
        raise ValueError("Lean scope must define contracts and external evidence boundaries")
    contracts, external = inventory["contracts"], inventory["external_evidence"]
    if not isinstance(contracts, dict) or not contracts:
        raise ValueError("Lean scope requires an independent nonempty contract inventory")
    for name, entry in contracts.items():
        if (
            not LEAN_CONTRACT_ID.fullmatch(name) or not isinstance(entry, list) or len(entry) < 2
            or not all(isinstance(value, str) and value.strip() for value in entry)
        ):
            raise ValueError(f"Lean scope contract {name!r} requires a description and implementation paths")
        for value in entry[1:]:
            path = pathlib.Path(value)
            if path.is_absolute() or ".." in path.parts or not (root / path).is_file():
                raise ValueError(f"Lean scope contract {name} has missing or invalid implementation path {value}")
    if not isinstance(external, dict) or not external or not all(
        isinstance(reason, str) and reason.strip() for reason in external.values()
    ):
        raise ValueError("Lean scope must justify external evidence boundaries")
    return set(contracts)


def check_lean_traceability(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    scope = INVARIANT_COVERAGE | POSTGRES_COVERAGE | RUNTIME_COVERAGE
    try:
        required = read_lean_contracts(root)
    except (OSError, ValueError) as exc:
        errors.append(f"invalid Lean eligibility inventory: {exc}")
    else:
        if missing := scope.keys() - required:
            errors.append(f"Lean proofs or traces outside the reviewed inventory: {', '.join(sorted(missing))}")
    if len(scope) != len(INVARIANT_COVERAGE) + len(POSTGRES_COVERAGE) + len(RUNTIME_COVERAGE):
        errors.append("Lean coverage contract IDs must be distinct across gate groups")
    if any(not proofs or not cases for proofs, cases in scope.values()):
        errors.append("each Lean contract must require both a proof and an implementation trace")
    if {name for proofs, _ in scope.values() for name in proofs} != set(proof_names()):
        errors.append("Lean scope and exact theorem inventory differ")
    if {case for _, cases in RUNTIME_COVERAGE.values() for case in cases} != set(RUNTIME_TRACE_CASES):
        errors.append("Lean runtime scope and executed trace inventory differ")
    if {case for _, cases in POSTGRES_COVERAGE.values() for case in cases} != set(POSTGRES_EXTRA_TRACES):
        errors.append("Lean PostgreSQL scope and executed trace inventory differ")
    for source, required in [(f"spec/lean/{name}", "") for name in PROOFS] + [
        (case.split("::", 1)[0], case.rsplit("::", 1)[-1])
        for case in RUNTIME_TRACE_CASES.keys() | POSTGRES_EXTRA_TRACES.keys()
    ]:
        path = root / source
        if not path.is_file() or (required and not re.search(
            rf"\bfn\s+{re.escape(required)}\s*\(", path.read_text(encoding="utf-8")
        )):
            errors.append(f"missing Lean model or implementation test: {source} {required}".rstrip())
    return errors


# ---------------------------------------------------------------------------
# Evidence Manifest Builder
# ---------------------------------------------------------------------------

TRACKED_EVIDENCE_ARTIFACTS: list[tuple[str, str]] = [
    ("Cargo.toml", "product_source"),
    ("Cargo.lock", "product_source"),
    ("fuzz/Cargo.lock", "quality_policy"),
    ("spec/lean/lean-toolchain", "formal_spec"),
    ("spec/lean/LocalOrder.lean", "formal_spec"),
    ("spec/lean/LocalLedger.lean", "formal_spec"),
    ("spec/lean/LocalGovernance.lean", "formal_spec"),
    ("spec/tla/LocalEdi.tla", "formal_spec"),
    ("spec/tla/LocalEdiProgress.tla", "formal_spec"),
    ("src/domain.rs", "product_source"),
    ("src/lib.rs", "product_source"),
    ("src/deployment_profile.rs", "product_source"),
    ("src/tenancy.rs", "product_source"),
    ("src/broker.rs", "product_source"),
    ("labs/p3/recovery/derive_checkpoints.py", "product_source"),
    ("labs/p3/recovery/project_suppression.py", "product_source"),
    ("labs/p3/recovery/verify_recovery.py", "product_source"),
    ("labs/p3/edi-ha/watch.py", "product_source"),
    ("labs/p3/edi-ha/qualify.py", "product_source"),
    ("labs/p3/edi-ha/inventory.py", "product_source"),
    ("labs/p3/audit/verify_audit.py", "product_source"),
    ("labs/p3/audit/export/reconcile_blob.py", "product_source"),
    ("labs/p3/audit-worm/scripts/probe.py", "product_source"),
    ("labs/p3/release/verify_release.py", "product_source"),
    ("labs/p3/release/verify_attested_release.py", "product_source"),
    ("src/as2_mdn.rs", "product_source"),
    ("src/capacity_trace.rs", "product_source"),
    ("src/bin/edi-collect-capacity.rs", "product_source"),
    ("src/bin/edi-check-capacity.rs", "product_source"),
    ("src/bin/edi-check-release-readiness.rs", "product_source"),
    ("src/bin/edi-r12-apply.rs", "product_source"),
    ("src/bin/edi-r12-load.rs", "product_source"),
    ("quality/sort_r12_logs.py", "product_source"),
    ("quality/r12_wal_sample.sql", "product_source"),
    ("quality/r12_wal_delta.py", "product_source"),
    ("src/bin/edi-local-gateway.rs", "product_source"),
    ("src/bin/edi-p2-apply.rs", "product_source"),
    ("src/bin/edi_local_gateway/as2.rs", "product_source"),
    ("src/pipeline.rs", "product_source"),
    ("src/raw.rs", "product_source"),
    ("src/p4_protocol.rs", "product_source"),
    ("src/p5_graph_ai.rs", "product_source"),
    ("src/p6_readiness.rs", "product_source"),
    ("tests/p4_p5_acceptance.rs", "property_test"),
    ("tests/release_readiness_cli.rs", "property_test"),
    ("tests/local_edi/as2_mdn.rs", "property_test"),
    ("tests/local_edi.rs", "property_test"),
    ("tests/local_edi/ledger_trace.rs", "property_test"),
    ("tests/local_edi/governance_trace.rs", "property_test"),
    ("tests/lean_support/mod.rs", "property_test"),
    ("tests/test_lean_recovery.py", "property_test"),
    ("tests/test_lean_audit_evidence.py", "property_test"),
    ("tests/local_edi/capacity.rs", "property_test"),
    ("tests/local_edi/https.rs", "property_test"),
    ("exercises/p3-pitr/tests.rs", "property_test"),
    ("tests/property_invariants.rs", "property_test"),
    ("tests/property/mod.rs", "property_test"),
    ("scripts/test-edi-local.sh", "property_test"),
    ("quality/check_quality_gates.py", "quality_policy"),
    ("quality/lean_gate.py", "quality_policy"),
    ("quality/run_quality_gates.py", "quality_policy"),
    ("quality/clone-disposition.json", "quality_policy"),
    ("quality/invariants-traceability.json", "quality_policy"),
    (str(LEAN_SCOPE), "quality_policy"),
    ("quality/evidence-manifest.schema.json", "quality_policy"),
    ("db/migrations/_0001_edi_schema.sql", "sql_migration"),
    ("db/migrations/0001_local_edi.sql", "sql_migration"),
    ("db/migrations/0002_r12_ready_inbox.sql", "sql_migration"),
    *[(f"spec/lean/{name}", "formal_spec") for name in PROOFS if name not in {
        "LocalOrder.lean", "LocalLedger.lean", "LocalGovernance.lean",
    }],
    *[(path, "property_test") for path in sorted({
        case.split("::", 1)[0] for case in RUNTIME_TRACE_CASES if case.startswith("tests/")
    })],
]


def _cmd_stdout(cmd: list[str], cwd: pathlib.Path) -> str:
    try:
        res = subprocess.run(
            cmd,
            cwd=str(cwd),
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        return res.stdout.strip().splitlines()[0] if res.stdout.strip() else "unknown"
    except (OSError, subprocess.CalledProcessError):
        return "unavailable"


def verified_invariants(root: pathlib.Path, results: list[GateResult], dirty: bool) -> list[str]:
    if dirty:
        return []
    passed = {result["gate_id"] for result in results if result["status"] == "passed"}
    trace = loads_strict_json((root / TRACEABILITY).read_bytes())
    return sorted(
        inv["id"] for inv in trace["invariants"]
        if inv.get("evidence_gates") and set(inv["evidence_gates"]) <= passed
    )


def measure_lean_scope(root: pathlib.Path, results: list[GateResult], dirty: bool) -> dict[str, list[str]]:
    passed = {result["gate_id"] for result in results if result["status"] == "passed"}
    verified: list[str] = []
    if not dirty:
        if INVARIANT_LEAN_GATES <= passed:
            verified.extend(INVARIANT_COVERAGE | POSTGRES_COVERAGE)
        if RUNTIME_LEAN_GATES <= passed:
            verified.extend(RUNTIME_COVERAGE)
    return {
        "required": sorted(read_lean_contracts(root)),
        "verified": sorted(verified),
    }


def build_evidence_manifest(
    root: pathlib.Path, mode: str, gate_results: list[GateResult],
) -> dict[str, Any]:
    git_commit, git_tree_dirty = evidence_checkout(root)

    tool_versions = {
        "python": sys.version.split()[0],
        "rustc": _cmd_stdout(["rustc", "--version"], root),
        "cargo": _cmd_stdout(["cargo", "--version"], root),
        "clippy": _cmd_stdout(["cargo", "clippy", "--version"], root),
        "lean": _cmd_stdout(["lean", "--version"], root / "spec" / "lean"),
        "ruff": _cmd_stdout(["ruff", "--version"], root),
        "jscpd": _cmd_stdout(["jscpd", "--version"], root),
        "cargo-fuzz": _cmd_stdout(["cargo", "fuzz", "--version"], root),
    }
    if mode == "nightly":
        pg_bin = os.environ.get("PG_BIN")
        postgres = str(pathlib.Path(pg_bin) / "postgres") if pg_bin else "postgres"
        tool_versions.update({
            "cargo-deny": _cmd_stdout(["cargo", "deny", "--version"], root),
            "cargo-mutants": _cmd_stdout(["cargo", "mutants", "--version"], root),
            "pyright": _cmd_stdout(["pyright", "--version"], root),
            "postgres": _cmd_stdout([postgres, "--version"], root),
            "openssl": _cmd_stdout(["openssl", "version"], root),
            "java": _cmd_stdout(["java", "-version"], root),
        })

    artifacts: list[dict[str, Any]] = []
    for rel_path, role in TRACKED_EVIDENCE_ARTIFACTS:
        full = root / rel_path
        raw = full.read_bytes()
        artifacts.append(
            {
                "path": rel_path,
                "sha256": sha256_hex(raw),
                "byte_length": len(raw),
                "role": role,
            }
        )

    return {
        "schema_version": "2.1",
        "repository": "rioriost/edi-framework",
        "git_commit": git_commit,
        "git_tree_dirty": git_tree_dirty,
        "generated_at": utc_now(),
        "mode": mode,
        "tool_versions": tool_versions,
        "gate_results": gate_results,
        "invariants_verified": verified_invariants(root, gate_results, git_tree_dirty),
        "lean_scope": measure_lean_scope(root, gate_results, git_tree_dirty),
        "artifacts": artifacts,
    }


def run_static_gates(root: pathlib.Path) -> int:
    checks = [
        ("rule1_tautological_assertions", check_rule1_tautological_assertions),
        ("rule2_silent_exception_swallowing", check_rule2_silent_exceptions),
        ("rule3_rust_non_test_safety", check_rule3_rust_non_test_safety),
        ("rule4_stale_names_and_paths", check_rule4_stale_names_and_paths),
        ("rule5_github_actions_sha_pinning", check_rule5_github_actions_pinning),
        ("phase02_clone_disposition_and_independence", check_clone_disposition_and_independence),
        ("phase04_invariants_traceability", check_invariants_traceability),
        ("lean_contract_traceability", check_lean_traceability),
    ]

    all_errors: list[str] = []

    for gate_id, fn in checks:
        errs = fn(root)
        if errs:
            print(f"GATE {gate_id}: FAILED ({len(errs)} violation(s) found)")
            all_errors.extend(f"[{gate_id}] {e}" for e in errs)
        else:
            print(f"GATE {gate_id}: PASSED (0 violations)")

    if all_errors:
        print("\nQuality gate violations detected:", file=sys.stderr)
        for err in all_errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("All static quality gates passed.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check static quality gates or pinned release evidence.")
    parser.add_argument("--check-release-evidence", nargs=2, metavar=("DIR", "MANIFEST_SHA256"))
    args = parser.parse_args(argv)
    if args.check_release_evidence is None:
        return run_static_gates(REPO_ROOT)
    directory, digest = args.check_release_evidence
    if errors := validate_release_evidence(pathlib.Path(directory), REPO_ROOT, digest):
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("All required nightly gates passed; release evidence hashes match this checkout.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
