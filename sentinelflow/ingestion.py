"""Read local JSONL and commit source records, canonical events and import outcomes."""

import json
import math
from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime
from hashlib import sha256
from ntpath import basename
from json import JSONDecodeError
from uuid import UUID, uuid4

from sqlalchemy import Text, cast, insert, select, text
from sqlalchemy.orm import Session

from sentinelflow.botsv3 import validate_botsv3
from sentinelflow.connectors import (
    RejectedRow, SourceIdentity, validate_network_sensor, validate_otrf_sysmon, validate_psl, validate_wazuh,
)
from sentinelflow.evidence import require_canonical_integrity, stage_source_evidence
from sentinelflow.lanl import CONNECTOR as LANL_CONNECTOR, validate_lanl
from sentinelflow.models import CanonicalEvent, SourceImportBatch, SourceImportRow
from sentinelflow.normalization import normalize_event, source_event_uuid
from sentinelflow.serialization import canonical_payload_digest, json_line, source_line_bytes, timestamp
from sentinelflow.source_registry import fingerprint_source, lock_import_registry, observed_source, resolve_source

CONNECTORS = {
    "psl": validate_psl,
    "wazuh": validate_wazuh,
    "otrf_sysmon": validate_otrf_sysmon,
    "network_sensor": validate_network_sensor,
    "botsv3": validate_botsv3,
    LANL_CONNECTOR: validate_lanl,
}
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


def _record_observation(
    session: Session, batch: SourceImportBatch, number: int, raw: bytes,
    payload: dict, identity: SourceIdentity, binding: dict,
) -> dict:
    event_id = source_event_uuid(batch.connector, identity, payload, binding)
    digest = sha256(json_line(fingerprint_source(batch.connector, payload, binding))).hexdigest()
    existing = session.get(CanonicalEvent, event_id)
    conflict_ref = None
    row = {
        "status": "accepted",
        "source_event_id": identity.event_id,
        "source_instance_id": identity.instance_id,
        "source_event_type": identity.event_type,
        "payload": payload,
        "canonical_event_id": event_id,
        "raw_bytes": raw,
        "source_identity": binding,
    }
    if existing is None:
        event = normalize_event(
            batch.connector, payload, identity, event_id, batch.id,
            number, raw, batch.imported_at,
        )
        session.execute(insert(CanonicalEvent).values(
            id=event_id, origin_batch_id=batch.id, origin_line_number=number,
            source_payload_sha256=digest, payload=event,
            canonical_payload_sha256=canonical_payload_digest(event_id, batch.id, number, event),
            canonical_digest_origin="at_ingest",
        ))
    elif existing.source_payload_sha256 == digest:
        row["status"] = "duplicate"
    else:
        conflict_ref = f"{existing.origin_batch_id}:{existing.origin_line_number}"
        row.update(
            status="conflict",
            error_code="source_identity_conflict",
            reason="This source identity already has a different payload. The original event was retained.",
        )
    stage_source_evidence(session, batch, number, row, conflicts_with_ref=conflict_ref, content_digest=digest)
    return row


def stage_import(
    session: Session, connector: str, lines: Iterable[bytes], input_name: str, *,
    instance_id: UUID | None = None, scope: str | None = None, allow_local: bool = True,
) -> dict:
    validate = CONNECTORS[connector]
    allow_local = allow_local and connector not in {"network_sensor", "botsv3"}
    # Serialize batch writers while allowing reports to read committed events. This keeps
    # the first observation stable even when concurrent files contain different line orders.
    session.execute(text("LOCK TABLE canonical_events IN SHARE ROW EXCLUSIVE MODE"))
    lock_import_registry(session, may_discover=instance_id is None and allow_local)
    batch = SourceImportBatch(
        id=uuid4(), connector=connector, input_name=basename(input_name), imported_at=datetime.now(UTC)
    )
    session.add(batch)
    session.flush()

    pending = []
    bindings = {}
    resolved = {}
    for number, line in enumerate(lines, start=1):
        row = {"batch_id": batch.id, "line_number": number}
        raw = source_line_bytes(line)
        try:
            payload = _parse(line, number)
            identity = validate(payload)
            observed = observed_source(connector, identity, payload)
            if observed not in resolved:
                resolved[observed] = resolve_source(session, connector, observed, instance_id=instance_id,
                                                    scope=scope, allow_local=allow_local)
            binding = resolved[observed]
            if instance_id is not None and (
                ("scope_id" in payload and payload["scope_id"] != scope)
                or ("tenant_id" in payload and payload["tenant_id"] != binding["tenant"])
            ):
                raise RejectedRow("source_scope_mismatch", "Payload scope or tenant differs from the selected instance")
            row.update(_record_observation(session, batch, number, raw, payload, identity, binding))
            bindings[observed] = binding
        except RejectedRow as error:
            row.update(status="rejected", error_code=error.code, reason=str(error))
        except RecursionError:
            row.update(
                status="rejected",
                error_code="invalid_json_value",
                reason="JSON value exceeds supported nesting",
            )
        if row["status"] == "rejected":
            row["raw_bytes"] = raw
            stage_source_evidence(session, batch, number, row, conflicts_with_ref=None, content_digest=None)
        pending.append(row)
        if len(pending) == INSERT_CHUNK:
            session.execute(insert(SourceImportRow), pending)
            pending.clear()
    if pending:
        session.execute(insert(SourceImportRow), pending)
    batch.source_bindings = [bindings[key] for key in sorted(bindings)]
    return _manifest(session, batch)


def _manifest(session: Session, batch: SourceImportBatch) -> dict:
    rows = session.execute(
        select(
            SourceImportRow.line_number.label("line"),
            SourceImportRow.status,
            SourceImportRow.source_event_id,
            SourceImportRow.source_instance_id,
            SourceImportRow.source_event_type,
            cast(SourceImportRow.canonical_event_id, Text).label("canonical_event_id"),
            SourceImportRow.error_code,
            SourceImportRow.reason,
            SourceImportRow.source_identity,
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
        "source_bindings": batch.source_bindings,
        "accepted": counts["accepted"],
        "duplicate": counts["duplicate"],
        "conflict": counts["conflict"],
        "rejected": counts["rejected"],
        "records": records,
    }


def import_report(session: Session, batch_id: UUID) -> dict | None:
    batch = session.get(SourceImportBatch, batch_id)
    return _manifest(session, batch) if batch is not None else None


def export_canonical(session: Session, batch_id: UUID) -> list[dict] | None:
    if session.get(SourceImportBatch, batch_id) is None:
        return None
    events = session.scalars(
        select(CanonicalEvent)
        .where(CanonicalEvent.origin_batch_id == batch_id)
        .order_by(CanonicalEvent.origin_line_number)
    )
    payloads = []
    for event in events:
        require_canonical_integrity(event)
        payloads.append(event.payload)
    return payloads
