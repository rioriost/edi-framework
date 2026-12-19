"""Merge unsorted R12 NDJSON exports by their decoded tenant and message keys."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import tempfile
from collections.abc import Iterator, Sequence
from itertools import count
from pathlib import Path

from quality.shared_helpers import loads_strict_json

MAX_ROW_BYTES = 4096
KEY = re.compile(r"[A-Za-z0-9_-]{1,64}")


def keyed_rows(path: Path) -> Iterator[bytes]:
    with path.open("rb") as source:
        for number in count(1):
            row = source.readline(MAX_ROW_BYTES + 1)
            if not row:
                return
            if len(row) > MAX_ROW_BYTES or not row.endswith(b"\n"):
                raise ValueError(f"{path}:{number}: expected a complete line of at most 4,096 bytes")
            try:
                record = loads_strict_json(row)
            except (ValueError, RecursionError) as error:
                raise ValueError(f"{path}:{number}: invalid JSON") from error
            message = record.get("message") if isinstance(record, dict) else None
            tenant = message.get("tenant_id") if isinstance(message, dict) else None
            key = message.get("message_key") if isinstance(message, dict) else None
            if not isinstance(tenant, str) or not KEY.fullmatch(tenant):
                raise ValueError(f"{path}:{number}: invalid tenant_id")
            if not isinstance(key, str) or not KEY.fullmatch(key):
                raise ValueError(f"{path}:{number}: invalid message_key")
            yield b"%s\t%s\t%s" % (tenant.encode("ascii"), key.encode("ascii"), row)


def sort_logs(output: Path, inputs: Sequence[Path]) -> None:
    if os.path.lexists(output):
        raise FileExistsError(f"output already exists: {output}")
    with tempfile.TemporaryDirectory(prefix=".r12-sort-", dir=output.parent) as scratch:
        work = Path(scratch)
        merged = work / "keyed.tsv"
        command = ["sort", "-S", "64M", "-T", scratch, "-t", "\t", "-k1,1", "-k2,2", "-s"]
        with merged.open("wb") as sink, subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=sink, env={**os.environ, "LC_ALL": "C"}
        ) as sorter:
            keyed = sorter.stdin
            if keyed is None:
                sorter.kill()
                raise OSError("external sort input pipe is unavailable")
            try:
                with keyed:
                    for path in inputs:
                        for row in keyed_rows(path):
                            keyed.write(row)
                status = sorter.wait()
            except (OSError, ValueError, KeyboardInterrupt):
                sorter.kill()
                raise
            if status != 0:
                raise ValueError("external sort failed")
        with merged.open("rb") as source, tempfile.NamedTemporaryFile(dir=work) as result:
            for row in source:
                result.write(row.split(b"\t", 2)[2])
            result.flush()
            os.fsync(result.fileno())
            os.link(result.name, output)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, metavar="NEW_OUTPUT.ndjson")
    parser.add_argument("inputs", type=Path, nargs="+", metavar="INPUT.ndjson")
    args = parser.parse_args()
    try:
        sort_logs(args.output, args.inputs)
    except (OSError, ValueError) as error:
        parser.exit(1, f"R12 log sort failed: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
