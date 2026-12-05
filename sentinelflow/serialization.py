import json
from datetime import UTC, datetime


def timestamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def json_line(payload: dict) -> bytes:
    return (json.dumps(payload, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n").encode()


def source_line_bytes(line: bytes) -> bytes:
    """Remove the JSONL delimiter while retaining all bytes of the source record."""
    if line.endswith(b"\r\n"):
        return line[:-2]
    return line.removesuffix(b"\n")
