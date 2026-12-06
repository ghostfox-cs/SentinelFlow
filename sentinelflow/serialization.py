import json
from hashlib import sha256
from datetime import UTC, datetime


def timestamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def json_line(payload: dict) -> bytes:
    return (json.dumps(payload, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n").encode()


def canonical_payload_digest(event_id, batch_id, line_number, payload) -> str:
    content = {
        "event_id": str(event_id),
        "origin_batch_id": str(batch_id),
        "origin_line_number": line_number,
        "payload": payload,
    }
    return sha256(b"sentinelflow:canonical-event:1.0.0\n" + json_line(content)).hexdigest()


def source_line_bytes(line: bytes) -> bytes:
    """Remove the JSONL delimiter while retaining all bytes of the source record."""
    if line.endswith(b"\r\n"):
        return line[:-2]
    return line.removesuffix(b"\n")
