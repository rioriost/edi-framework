"""Compare the real offline R12 WAL summarizer with a decoded-observation Lean model."""

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "spec" / "lean"
sys.path.insert(0, str(ROOT))

from quality.r12_wal_delta import summarize  # noqa: E402

THEOREMS = (
    "summarize_iff",
    "accepted_writer_continuity",
    "accepted_brackets_final_commit",
    "accepted_exact_deltas",
    "accepted_framing_iff",
)
RUN = "synthetic-r12"
SECOND = 1_000_000
START = 10 * SECOND
END = START + 3 * SECOND
COMMIT = END + 200_000


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def queue(*, count=4, last_commit=COMMIT):
    return {
        "run_id": RUN,
        "last_commit_unix_us": last_commit,
        "samples": [
            {"sampled_unix_us": START + i * SECOND, "uncommitted": 0, "oldest_age_us": None}
            for i in range(count)
        ],
    }


def sample(at, lsn, wal_bytes, records, fpi):
    return {
        "run_id": RUN,
        "writer_id": "synthetic-writer-a",
        "wal_timeline": "0000000A",
        "postmaster_started_unix_us": 10,
        "stats_reset_unix_us": None,
        "sampled_unix_us": at,
        "in_recovery": False,
        "wal_lsn": lsn,
        "wal_bytes": wal_bytes,
        "wal_records": records,
        "wal_fpi": fpi,
    }


class LeanWalEvidenceComparison(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=".", prefix=".wal-evidence-")))
        self.queue_path = root / "queue.json"
        self.samples_path = root / "wal.ndjson"
        self.vectors = []

    def add(self, name, report, rows, *, rejects=None, queue_size=None,
            last_line_size=None, final_newline=True, **checks):
        with self.subTest(case=name):
            raw_queue = encode(report).encode()
            if queue_size is not None:
                self.assertLessEqual(len(raw_queue), queue_size)
                raw_queue = raw_queue.ljust(queue_size)
            lines = [(encode(row) + "\n").encode() for row in rows]
            if last_line_size is not None:
                self.assertLessEqual(len(lines[-1]), last_line_size)
                lines[-1] = lines[-1][:-1].ljust(last_line_size - 1) + b"\n"
            if not final_newline:
                lines[-1] = lines[-1].removesuffix(b"\n")
            self.queue_path.write_bytes(raw_queue)
            self.samples_path.write_bytes(b"".join(lines))
            actual = None
            if rejects is None:
                actual = summarize(self.samples_path, self.queue_path)
                for field, expected in checks.items():
                    self.assertEqual(actual[field], expected)
            else:
                with self.assertRaisesRegex(ValueError, re.escape(rejects)):
                    summarize(self.samples_path, self.queue_path)
            query = {
                "queue": report,
                "queue_bytes": len(raw_queue),
                "samples": rows,
                "frames": [{"bytes": len(line), "newline": line.endswith(b"\n")} for line in lines],
            }
            self.vectors.append((name, query, actual))

    def vectors_by_family(self):
        report = queue()
        rows = [
            sample(START - 500_000, "0/ffffFFF0", 101, 11, 5),
            sample(START - 1, "0/fffffff8", 120, 12, 5),
            sample(START, "1/0", 130, 13, 6),
            sample(START + 123_000, "1/1", 160, 14, 7),
            sample(END - 1, "1/20", 170, 18, 8),
            sample(END, "00000001/00000020", 170, 18, 8),
            sample(COMMIT, "1/2a", 221, 20, 9),
        ]
        before, _, at_start, middle, _, at_end, after = rows
        self.add(
            "exact boundaries and full-file deltas across LSN carry",
            report,
            rows,
            window_start_unix_us=START,
            window_end_unix_us=END,
            last_commit_unix_us=COMMIT,
            first_sampled_unix_us=START - 500_000,
            last_sampled_unix_us=COMMIT,
            sample_count=7,
            in_window_sample_count=3,
            wal_bytes_delta=120,
            wal_records_delta=9,
            wal_fpi_delta=4,
            wal_lsn_advance_bytes=58,
        )
        self.add(
            "a later sample changes first-to-last delta",
            report,
            [*rows, sample(COMMIT + 2_000, "1/2f", 231, 20, 9)],
            last_sampled_unix_us=COMMIT + 2_000,
            wal_bytes_delta=130,
            wal_lsn_advance_bytes=63,
        )
        self.add(
            "sparse observation with zero advances",
            report,
            [before | {"sampled_unix_us": at} for at in (START - 1, END - 1, COMMIT)],
            in_window_sample_count=1,
            wal_bytes_delta=0,
            wal_records_delta=0,
            wal_fpi_delta=0,
            wal_lsn_advance_bytes=0,
        )
        self.add(
            "wide integer deltas and maximal LSN",
            report,
            [
                sample(START - 1, "0/0", 0, 0, 0),
                sample(START, "0/0", 0, 0, 0),
                sample(COMMIT, "FFFFFFFF/ffffffff", 2**64 + 9, 2**65, 2**66),
            ],
            wal_bytes_delta=2**64 + 9,
            wal_records_delta=2**65,
            wal_fpi_delta=2**66,
            wal_lsn_advance_bytes=2**64 - 1,
        )
        stable_reset = [row | {"stats_reset_unix_us": before["sampled_unix_us"]} for row in rows]
        self.add(
            "stable nonnull reset exactly at first observation",
            report,
            stable_reset,
            stats_reset_unix_us=before["sampled_unix_us"],
        )
        named_run = "\u2003run 🧪 "
        writer = "\u3000writer é\t"
        self.add(
            "nonblank labels are preserved, not canonicalized or authenticated",
            report | {"run_id": named_run},
            [row | {"run_id": named_run, "writer_id": writer} for row in rows],
            run_id=named_run,
            writer_id=writer,
        )
        self.add(
            "postmaster start exactly at first observation",
            report,
            [row | {"postmaster_started_unix_us": before["sampled_unix_us"]} for row in rows],
            postmaster_started_unix_us=before["sampled_unix_us"],
        )

        for name, changes, error in (
            ("run changes", {"run_id": "other"}, "run_id differs from the queue report"),
            ("writer changes", {"writer_id": "other"}, "writer_id changed"),
            ("whitespace on writer changes the label", {"writer_id": " synthetic-writer-a"}, "writer_id changed"),
            ("timeline changes", {"wal_timeline": "0000000B"}, "wal_timeline changed"),
            ("postmaster restarts", {"postmaster_started_unix_us": 11}, "postmaster_started_unix_us changed"),
            ("statistics reset appears", {"stats_reset_unix_us": 11}, "stats_reset_unix_us changed"),
            ("standby not accepted", {"in_recovery": True}, "from a writer, not a standby"),
            ("numeric false is not a writer observation", {"in_recovery": 0}, "from a writer, not a standby"),
            ("same time", {"sampled_unix_us": START}, "sample time did not advance"),
            ("reverse time", {"sampled_unix_us": START - 1}, "sample time did not advance"),
            ("WAL byte count decreases", {"wal_bytes": 129}, "wal_bytes decreased"),
            ("WAL record count decreases", {"wal_records": 12}, "wal_records decreased"),
            ("WAL full-page-image count decreases", {"wal_fpi": 5}, "wal_fpi decreased"),
            ("LSN decreases through word boundary", {"wal_lsn": "0/FFFFFFFF"}, "wal_lsn decreased"),
            ("empty writer label", {"writer_id": "\u2003\t\u0085"}, "required string field: 'writer_id'"),
            ("zero timeline", {"wal_timeline": "00000000"}, "invalid WAL timeline"),
            ("lowercase timeline", {"wal_timeline": "0000000a"}, "invalid WAL timeline"),
            ("short timeline", {"wal_timeline": "A"}, "invalid WAL timeline"),
            ("bad timeline hex digit", {"wal_timeline": "0000000G"}, "invalid WAL timeline"),
            ("oversized high LSN word", {"wal_lsn": "000000001/0"}, "invalid WAL LSN"),
            ("oversized low LSN word", {"wal_lsn": "1/000000001"}, "invalid WAL LSN"),
            ("LSN has another separator", {"wal_lsn": "1/0/0"}, "invalid WAL LSN"),
            ("LSN has an empty word", {"wal_lsn": "1/"}, "invalid WAL LSN"),
            ("bad hexadecimal LSN", {"wal_lsn": "1/G"}, "invalid WAL LSN"),
            ("zero postmaster start", {"postmaster_started_unix_us": 0}, "invalid postmaster start"),
            ("future postmaster start", {"postmaster_started_unix_us": END}, "invalid postmaster start"),
            ("zero reset", {"stats_reset_unix_us": 0}, "invalid postmaster start or statistics reset time"),
            ("future reset", {"stats_reset_unix_us": END}, "invalid postmaster start or statistics reset time"),
            ("boolean counter", {"wal_fpi": False}, "wal_fpi must be a nonnegative integer"),
            ("negative counter", {"wal_records": -1}, "wal_records must be a nonnegative integer"),
        ):
            self.add(name, report, [*rows[:3], middle | changes, *rows[4:]], rejects=error)

        lost_reset = stable_reset[3] | {"stats_reset_unix_us": None}
        self.add("statistics reset disappears", report, [*stable_reset[:3], lost_reset, *stable_reset[4:]],
                 rejects="stats_reset_unix_us changed")
        self.add("all sample run IDs disagree with the queue", report, [row | {"run_id": RUN + " "} for row in rows],
                 rejects="run_id differs from the queue report")
        self.add("writer change in final sample", report, [*rows[:-1], after | {"writer_id": "other"}],
                 rejects="writer_id changed")
        self.add("missing sample field", report, [{k: v for k, v in before.items() if k != "wal_fpi"}, *rows[1:]],
                 rejects="expected the fields emitted by r12_wal_sample.sql")
        self.add("extra sample field", report, [before | {"other": 1}, *rows[1:]],
                 rejects="expected the fields emitted by r12_wal_sample.sql")

        boundary_error = "at or after both offer-window end and last commit"
        self.add("no observations", report, [], rejects="no WAL samples")
        self.add("first observation at offer start", report, rows[2:], rejects="before the offer window")
        self.add("offer end is not a within-window observation", report, [before, at_end, after],
                 rejects="within the offer window")
        self.add("offer end does not bracket a later commit", report, rows[:-1], rejects=boundary_error)
        self.add("one microsecond before drain", report, [*rows[:-1], after | {"sampled_unix_us": COMMIT - 1}],
                 rejects=boundary_error)
        for name, committed in (("early final commit", START + 5), ("final commit at start", START), ("at end", END)):
            self.add(name, report | {"last_commit_unix_us": committed}, rows[:-1],
                     last_sampled_unix_us=END, last_commit_unix_us=committed)
        self.add("early final commit does not substitute for offer end",
                 report | {"last_commit_unix_us": START + 5}, rows[:-2], rejects=boundary_error)

        for name, changes, error in (
            ("reconciled last commit missing", {k: v for k, v in report.items() if k != "last_commit_unix_us"},
             "expected an edi-collect-capacity --queue-samples report"),
            ("commit before offer start", report | {"last_commit_unix_us": START - 1},
             "last commit precedes the offer window"),
            ("blank queue run identity", report | {"run_id": "\u1680\u3000"}, "required string field: 'run_id'"),
            ("queue interval skipped", report | {"samples": [report["samples"][0], report["samples"][2]]},
             "queue sample times must be consecutive seconds"),
            ("queue interval out of order", report | {"samples": report["samples"][::-1]},
             "queue sample times must be consecutive seconds"),
            ("one queue interval endpoint", queue(count=1), "expected 2 to 3,601 queue samples"),
            ("too many queue endpoints", queue(count=3602), "expected 2 to 3,601 queue samples"),
        ):
            self.add(name, changes, rows, rejects=error)
        self.add("minimum queue window", queue(count=2), [before, at_start, after],
                 window_end_unix_us=START + SECOND)
        max_endpoint = START + 3600 * SECOND
        self.add("maximum queue window", queue(count=3601), [before, at_start, after | {"sampled_unix_us": max_endpoint}],
                 window_end_unix_us=max_endpoint, last_sampled_unix_us=max_endpoint)
        self.add("exact queue byte limit", report, rows, queue_size=1048576, sample_count=7)
        self.add("queue one byte over limit", report, rows, queue_size=1048577, rejects="queue report exceeds 1 MiB")
        self.add("exact WAL line byte limit includes newline", report, rows, last_line_size=4096, sample_count=7)
        self.add("WAL line one byte over limit", report, rows, last_line_size=4097,
                 rejects="expected a complete line of at most 4,096 bytes")
        self.add("last WAL line without newline", report, rows, final_newline=False,
                 rejects="expected a complete line of at most 4,096 bytes")

    def test_offline_wal_evidence_matches_lean(self):
        self.vectors_by_family()

        lean = os.environ.get("LEAN_BIN", "lean")
        version = subprocess.run([lean, "--version"], cwd=SPEC, text=True, capture_output=True,
                                 check=True, timeout=20)
        self.assertRegex(version.stdout, r"Lean \(version 4\.19\.0,")
        model = SPEC / "LocalWalEvidence.lean"
        proofs = [f"LocalWalEvidence.{name}" for name in THEOREMS]
        checked = subprocess.run(
            [lean, "-DwarningAsError=true", "--stdin"], cwd=SPEC, text=True, capture_output=True, timeout=90,
            input=model.read_text(encoding="utf-8") + "".join(f"\n#print axioms {name}\n" for name in proofs),
        )
        self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
        self.assertEqual(checked.stdout.splitlines(), [f"'{name}' does not depend on any axioms" for name in proofs])

        compared = subprocess.run(
            [lean, "--run", model.name], cwd=SPEC, encoding="utf-8", capture_output=True, timeout=90,
            input="".join(encode(query) + "\n" for _, query, _ in self.vectors),
        )
        self.assertEqual(compared.returncode, 0, compared.stderr + compared.stdout[:500])
        output = compared.stdout.removesuffix("\n").split("\n")
        self.assertEqual(len(output), len(self.vectors))
        for (name, _, expected), answer in zip(self.vectors, output, strict=True):
            self.assertEqual(encode(json.loads(answer)), encode(expected), name)
        print(f"Lean/Python: {len(output)} matched R12 WAL evidence vectors.")


if __name__ == "__main__":
    unittest.main()
