"""Compare one writer's cumulative WAL samples against a reconciled R12 run."""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass
from pathlib import Path

from quality.shared_helpers import loads_strict_json, require_non_empty_str

MAX_SAMPLE_BYTES = 4096
MAX_QUEUE_BYTES = 1024 * 1024
SECOND_US = 1_000_000
LSN = re.compile(r"([0-9A-Fa-f]{1,8})/([0-9A-Fa-f]{1,8})")
TIMELINE = re.compile(r"[0-9A-F]{8}")
COUNTERS = ("wal_bytes", "wal_records", "wal_fpi")
FIELDS = {
    "run_id",
    "writer_id",
    "wal_timeline",
    "sampled_unix_us",
    "postmaster_started_unix_us",
    "stats_reset_unix_us",
    "in_recovery",
    "wal_lsn",
    *COUNTERS,
}


@dataclass(frozen=True)
class RunWindow:
    run_id: str
    start_unix_us: int
    end_unix_us: int
    last_commit_unix_us: int


@dataclass(frozen=True)
class Sample:
    sampled_unix_us: int
    generation: dict[str, str | int | None]
    counters: dict[str, int]


def integer(row: dict[str, object], key: str) -> int:
    value = row.get(key)
    if type(value) is not int or value < 0:
        raise ValueError(f"{key} must be a nonnegative integer")
    return value


def read_window(path: Path) -> RunWindow:
    with path.open("rb") as source:
        raw = source.read(MAX_QUEUE_BYTES + 1)
    try:
        if len(raw) > MAX_QUEUE_BYTES:
            raise ValueError("queue report exceeds 1 MiB")
        report = loads_strict_json(raw)
        if not isinstance(report, dict) or report.keys() != {"run_id", "last_commit_unix_us", "samples"}:
            raise ValueError("expected an edi-collect-capacity --queue-samples report")
        run_id = require_non_empty_str(report, "run_id")
        last_commit = integer(report, "last_commit_unix_us")
        samples = report["samples"]
        if not isinstance(samples, list) or not 2 <= len(samples) <= 3601:
            raise ValueError("expected 2 to 3,601 queue samples")
        times = []
        for sample in samples:
            if not isinstance(sample, dict):
                raise ValueError("expected a queue sample object")
            times.append(integer(sample, "sampled_unix_us"))
        start, end = times[0], times[-1]
        if any(at != start + second * SECOND_US for second, at in enumerate(times)):
            raise ValueError("queue sample times must be consecutive seconds")
        if last_commit < start:
            raise ValueError("last commit precedes the offer window")
        return RunWindow(run_id, start, end, last_commit)
    except (ValueError, RecursionError) as error:
        raise ValueError(f"{path}: {error}") from error


def parse_sample(raw: bytes) -> Sample:
    if len(raw) > MAX_SAMPLE_BYTES or not raw.endswith(b"\n"):
        raise ValueError("expected a complete line of at most 4,096 bytes")
    row = loads_strict_json(raw)
    if not isinstance(row, dict) or row.keys() != FIELDS:
        raise ValueError("expected the fields emitted by r12_wal_sample.sql")
    if row["in_recovery"] is not False:
        raise ValueError("expected a sample from a writer, not a standby")

    run_id = require_non_empty_str(row, "run_id")
    writer = require_non_empty_str(row, "writer_id")
    timeline = require_non_empty_str(row, "wal_timeline")
    if not TIMELINE.fullmatch(timeline) or timeline == "00000000":
        raise ValueError("invalid WAL timeline")
    lsn = LSN.fullmatch(require_non_empty_str(row, "wal_lsn"))
    if not lsn:
        raise ValueError("invalid WAL LSN")
    sampled = integer(row, "sampled_unix_us")
    started = integer(row, "postmaster_started_unix_us")
    reset = None if row["stats_reset_unix_us"] is None else integer(row, "stats_reset_unix_us")
    if not 0 < started <= sampled or (reset is not None and not 0 < reset <= sampled):
        raise ValueError("invalid postmaster start or statistics reset time")
    return Sample(
        sampled_unix_us=sampled,
        generation={
            "run_id": run_id,
            "writer_id": writer,
            "wal_timeline": timeline,
            "postmaster_started_unix_us": started,
            "stats_reset_unix_us": reset,
        },
        counters={
            **{field: integer(row, field) for field in COUNTERS},
            "wal_lsn": (int(lsn[1], 16) << 32) | int(lsn[2], 16),
        },
    )


def summarize(path: Path, queue_report: Path) -> dict[str, str | int | None]:
    window = read_window(queue_report)
    first = previous = None
    sample_count = 0
    in_window_sample_count = 0
    with path.open("rb") as source:
        while line := source.readline(MAX_SAMPLE_BYTES + 1):
            sample_count += 1
            try:
                current = parse_sample(line)
                if current.generation["run_id"] != window.run_id:
                    raise ValueError("run_id differs from the queue report")
                if previous is not None:
                    for field, value in previous.generation.items():
                        if current.generation[field] != value:
                            raise ValueError(f"{field} changed")
                    if current.sampled_unix_us <= previous.sampled_unix_us:
                        raise ValueError("sample time did not advance")
                    for field, value in previous.counters.items():
                        if current.counters[field] < value:
                            raise ValueError(f"{field} decreased")
                if first is None:
                    first = current
                previous = current
                if window.start_unix_us <= current.sampled_unix_us < window.end_unix_us:
                    in_window_sample_count += 1
            except (ValueError, RecursionError) as error:
                raise ValueError(f"{path}:{sample_count}: {error}") from error
    if first is None or previous is None:
        raise ValueError(f"{path}: no WAL samples")
    if first.sampled_unix_us >= window.start_unix_us:
        raise ValueError(f"{path}: missing a WAL sample before the offer window")
    if not in_window_sample_count:
        raise ValueError(f"{path}: missing a WAL sample within the offer window")
    if previous.sampled_unix_us < max(window.end_unix_us, window.last_commit_unix_us):
        raise ValueError(f"{path}: missing a WAL sample at or after both offer-window end and last commit")
    return {
        **first.generation,
        "window_start_unix_us": window.start_unix_us,
        "window_end_unix_us": window.end_unix_us,
        "last_commit_unix_us": window.last_commit_unix_us,
        "first_sampled_unix_us": first.sampled_unix_us,
        "last_sampled_unix_us": previous.sampled_unix_us,
        "sample_count": sample_count,
        "in_window_sample_count": in_window_sample_count,
        **{f"{field}_delta": previous.counters[field] - first.counters[field] for field in COUNTERS},
        "wal_lsn_advance_bytes": previous.counters["wal_lsn"] - first.counters["wal_lsn"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("queue", type=Path, metavar="QUEUE.json")
    parser.add_argument("samples", type=Path, metavar="WAL_SAMPLES.ndjson")
    args = parser.parse_args()
    try:
        report = summarize(args.samples, args.queue)
    except (OSError, ValueError) as error:
        parser.exit(1, f"R12 WAL evidence rejected: {error}\n")
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
