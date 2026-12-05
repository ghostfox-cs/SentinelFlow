import json
from datetime import UTC, datetime


def timestamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def json_line(payload: dict) -> bytes:
    return (json.dumps(payload, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n").encode()
