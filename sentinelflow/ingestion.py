"""Read local JSONL files and stage source records with a shared import manifest."""

import json
import math
from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime
from json import JSONDecodeError
from uuid import UUID, uuid4

from sqlalchemy import insert, select
from sqlalchemy.orm import Session

from sentinelflow.connectors import RejectedRow, validate_psl, validate_wazuh
from sentinelflow.models import SourceImportBatch, SourceImportRow
from sentinelflow.serialization import timestamp

CONNECTORS = {"psl": validate_psl, "wazuh": validate_wazuh}
INSERT_CHUNK = 500


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise RejectedRow("duplicate_json_key", "JSON object contains duplicate keys")
        result[key] = value
    return result


def _invalid_constant(_value: str):
    raise RejectedRow("invalid_json_value", "JSON numbers must be finite")


def _finite_float(value: str) -> float:
    result = float(value)
    if not math.isfinite(result):
        _invalid_constant(value)
    return result


def _check_text(value: object) -> None:
    if isinstance(value, str):
        if "\x00" in value:
            raise RejectedRow("invalid_json_value", "JSON text contains a NUL character")
        value.encode("utf-8")
    elif isinstance(value, dict):
        for key, child in value.items():
            _check_text(key)
            _check_text(child)
    elif isinstance(value, list):
        for child in value:
            _check_text(child)


def _parse(line: bytes, number: int) -> dict:
    try:
        record = json.loads(
            line.decode("utf-8-sig" if number == 1 else "utf-8"),
            object_pairs_hook=_unique_object,
            parse_float=_finite_float,
            parse_constant=_invalid_constant,
        )
        _check_text(record)
    except JSONDecodeError as error:
        raise RejectedRow("invalid_json", f"Malformed JSON at column {error.colno}") from error
    except UnicodeError as error:
        raise RejectedRow("invalid_utf8", "Expected valid UTF-8 JSON text") from error
    except RejectedRow:
        raise
    except (RecursionError, ValueError) as error:
        raise RejectedRow("invalid_json_value", "JSON value exceeds supported limits") from error
    if not isinstance(record, dict):
        raise RejectedRow("invalid_json_object", "Expected one JSON object on each line")
    return record


def stage_import(session: Session, connector: str, lines: Iterable[bytes], input_name: str) -> dict:
    validate = CONNECTORS[connector]
    batch = SourceImportBatch(
        id=uuid4(), connector=connector, input_name=input_name, imported_at=datetime.now(UTC)
    )
    session.add(batch)
    session.flush()

    pending = []
    for number, line in enumerate(lines, start=1):
        row = {"batch_id": batch.id, "line_number": number}
        try:
            payload = _parse(line, number)
            identity = validate(payload)
        except RejectedRow as error:
            row.update(status="rejected", error_code=error.code, reason=str(error))
        except RecursionError:
            row.update(
                status="rejected",
                error_code="invalid_json_value",
                reason="JSON value exceeds supported nesting",
            )
        else:
            row.update(
                status="accepted",
                source_event_id=identity.event_id,
                source_instance_id=identity.instance_id,
                source_event_type=identity.event_type,
                payload=payload,
            )
        pending.append(row)
        if len(pending) == INSERT_CHUNK:
            session.execute(insert(SourceImportRow), pending)
            pending.clear()
    if pending:
        session.execute(insert(SourceImportRow), pending)
    return _manifest(session, batch)


def _manifest(session: Session, batch: SourceImportBatch) -> dict:
    rows = session.execute(
        select(
            SourceImportRow.line_number.label("line"),
            SourceImportRow.status,
            SourceImportRow.source_event_id,
            SourceImportRow.source_instance_id,
            SourceImportRow.source_event_type,
            SourceImportRow.error_code,
            SourceImportRow.reason,
        )
        .where(SourceImportRow.batch_id == batch.id)
        .order_by(SourceImportRow.line_number)
    ).mappings()
    records = [dict(row) for row in rows]
    counts = Counter(row["status"] for row in records)
    return {
        "batch_id": str(batch.id),
        "connector": batch.connector,
        "input_name": batch.input_name,
        "imported_at": timestamp(batch.imported_at),
        "received": len(records),
        "accepted": counts["accepted"],
        "rejected": counts["rejected"],
        "records": records,
    }


def import_report(session: Session, batch_id: UUID) -> dict | None:
    batch = session.get(SourceImportBatch, batch_id)
    return _manifest(session, batch) if batch is not None else None
