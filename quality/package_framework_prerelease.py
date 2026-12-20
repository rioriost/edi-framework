"""Bundle a framework source prerelease from separately pinned nightly evidence."""

from __future__ import annotations

import argparse
import gzip
import hashlib
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

from quality import check_quality_gates as gates
from quality.shared_helpers import atomic_write_json, loads_strict_json

EVIDENCE_FILES = ("manifest.json", *(f"{gate}.log" for gate in sorted(gates.RELEASE_GATES)))


def file_sha256(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def package_prerelease(root: Path, evidence: Path, manifest_sha256: str, output: Path) -> None:
    if not gates.SHA64_RE.fullmatch(manifest_sha256):
        raise ValueError("expected a pinned lowercase SHA-256 of manifest.json")
    if output.exists() or output.is_symlink():
        raise FileExistsError(f"output already exists: {output}")
    if output.parent.resolve().is_relative_to(root.resolve()):
        raise ValueError("output directory must be outside the verification checkout")

    with tempfile.TemporaryDirectory(prefix=".framework-prerelease-", dir=output.parent) as tmp:
        work = Path(tmp)
        staged = work / "evidence"
        staged.mkdir()
        # Archive exactly the bytes accepted by the release verifier, not a later read of the runner's directory.
        for name in EVIDENCE_FILES:
            shutil.copyfile(evidence / name, staged / name)
        if errors := gates.validate_release_evidence(staged, root, manifest_sha256):
            raise ValueError("\n".join(errors))

        manifest = loads_strict_json((staged / "manifest.json").read_bytes())
        commit = manifest["git_commit"]
        source_name = f"edi-framework-preview-{commit[:10]}.tar.gz"
        evidence_name = f"edi-framework-nightly-evidence-{commit[:10]}.tar.gz"
        bundle = work / "bundle"
        bundle.mkdir()

        source_tar = work / "source.tar"
        subprocess.run(
            ["git", "-c", "tar.umask=0022", "archive", "--format=tar",
             "--prefix=edi-framework/", f"--output={source_tar}", commit],
            cwd=root,
            check=True,
        )
        with source_tar.open("rb") as source, gzip.GzipFile(bundle / source_name, "wb", mtime=0) as archive:
            shutil.copyfileobj(source, archive)

        with gzip.GzipFile(bundle / evidence_name, "wb", mtime=0) as compressed:
            with tarfile.open(mode="w", fileobj=compressed) as archive:
                for name in EVIDENCE_FILES:
                    path = staged / name
                    entry = tarfile.TarInfo(name)
                    entry.size = path.stat().st_size
                    with path.open("rb") as log:
                        archive.addfile(entry, log)

        source_sha256 = file_sha256(bundle / source_name)
        evidence_sha256 = file_sha256(bundle / evidence_name)
        scope = manifest["lean_scope"]
        metadata_sha256 = atomic_write_json(bundle / "prerelease.json", {
            "schema_version": 1,
            "repository": manifest["repository"],
            "scope": "framework-source-prerelease",
            "source_commit": commit,
            "source_archive": source_name,
            "source_archive_sha256": source_sha256,
            "nightly_evidence": {
                "execution_commit": commit,
                "manifest_sha256": manifest_sha256,
                "bundle": evidence_name,
                "bundle_sha256": evidence_sha256,
                "passing_gates": len(manifest["gate_results"]),
            },
            "lean_scope": scope,
            "known_limits": [
                "Lean coverage is over the reviewed deterministic contract inventory, not all code paths.",
                "This package does not run the archive quickstart or qualify a production deployment.",
                "Live AS2 interoperability, managed HorizonDB R12 capacity, and target Azure controls "
                "including DES and Defender require separate evidence.",
            ],
        }, mode=0o644)
        (bundle / "SHA256SUMS").write_text(
            f"{source_sha256}  {source_name}\n"
            f"{evidence_sha256}  {evidence_name}\n"
            f"{metadata_sha256}  prerelease.json\n",
            encoding="utf-8",
        )
        if gates.evidence_checkout(root) != (commit, False):
            raise ValueError("checkout revision or dirty status changed while packaging")
        if output.exists() or output.is_symlink():
            raise FileExistsError(f"output already exists: {output}")
        bundle.rename(output)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-dir", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        package_prerelease(gates.REPO_ROOT, args.evidence_dir, args.manifest_sha256, args.output_dir.absolute())
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Framework prerelease rejected: {error}\n")
    print(f"Framework source prerelease: {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
