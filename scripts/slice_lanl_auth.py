#!/usr/bin/env python3
"""Export an inclusive time window from LANL Cyber1 auth.txt.gz as JSONL."""

from __future__ import annotations

import argparse
import gzip
import json
from pathlib import Path
from tempfile import NamedTemporaryFile


AUTH_FIELDS = (
    "source_user", "destination_user", "source_host", "destination_host",
    "authentication_type", "logon_type", "orientation", "outcome",
)


def slice_auth(
    archive: Path, output: Path, start: int, end: int, *, last_source_line: int | None = None,
) -> int:
    if not 1 <= start <= end:
        raise ValueError("expected 1 <= start <= end in dataset seconds")
    if archive.resolve() == output.resolve():
        raise ValueError("input and output must be different files")
    if last_source_line is not None and last_source_line < 1:
        raise ValueError("last source line must be positive")

    count = 0
    with NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="\n", dir=output.parent, delete=False,
    ) as target:
        temporary = Path(target.name)
        try:
            with gzip.open(archive, "rt", encoding="utf-8") as source:
                for line_number, line in enumerate(source, start=1):
                    timestamp, *values = line.rstrip("\r\n").split(",")
                    if len(values) != len(AUTH_FIELDS) or not timestamp.isdecimal():
                        raise ValueError(f"invalid LANL authentication row at line {line_number}")
                    dataset_second = int(timestamp)
                    if start <= dataset_second <= end:
                        event = {"dataset_second": dataset_second, "source_line": line_number}
                        event.update(zip(AUTH_FIELDS, (None if value == "?" else value for value in values)))
                        target.write(json.dumps(event) + "\n")
                        count += 1
                    if line_number == last_source_line:
                        break
                else:
                    if last_source_line is not None:
                        raise ValueError("last source line exceeds archive length")
            target.close()
            temporary.replace(output)
        finally:
            target.close()
            temporary.unlink(missing_ok=True)
    return count


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="local LANL Cyber1 auth.txt.gz")
    parser.add_argument("output", type=Path, help="destination JSONL file")
    parser.add_argument("--start", required=True, type=int, help="first dataset second to include")
    parser.add_argument("--end", required=True, type=int, help="last dataset second to include")
    parser.add_argument("--last-source-line", type=int, help="inclusive final line of a reviewed archive prefix")
    args = parser.parse_args()
    try:
        count = slice_auth(
            args.archive, args.output, args.start, args.end, last_source_line=args.last_source_line,
        )
    except (OSError, EOFError, ValueError) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    print(f"Wrote {count} authentication events to {args.output}")


if __name__ == "__main__":
    main()
