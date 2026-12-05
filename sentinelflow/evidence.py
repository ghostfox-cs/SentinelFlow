"""Resolve and verify the original source rows of canonical events."""

import re
from collections.abc import Iterable
from datetime import UTC, datetime
from hashlib import sha256
from uuid import UUID, uuid4

from sqlalchemy import and_, select
from sqlalchemy.orm import Session

from sentinelflow.models import CanonicalEvent, EvidenceVerification, SourceImportBatch, SourceImportRow
from sentinelflow.serialization import source_line_bytes, timestamp

DIGEST = re.compile(r"[0-9a-fA-F]{64}")


class EvidenceIntegrityError(ValueError):
    """The selected bytes do not match the canonical evidence reference."""


def _origin_query():
    return select(CanonicalEvent, SourceImportRow).outerjoin(
        SourceImportRow,
        and_(
            SourceImportRow.batch_id == CanonicalEvent.origin_batch_id,
            SourceImportRow.line_number == CanonicalEvent.origin_line_number,
        ),
    )


def batch_origins(session: Session, batch_id: UUID):
    statement = (
        _origin_query()
        .where(CanonicalEvent.origin_batch_id == batch_id)
        .order_by(CanonicalEvent.origin_line_number)
        .execution_options(yield_per=100)
    )
    return session.execute(statement)


def _reference(event: CanonicalEvent, row: SourceImportRow | None) -> dict:
    batch_id, line = event.origin_batch_id, event.origin_line_number
    evidence_id = f"{batch_id}:{line}"
    storage_ref = f"import://{batch_id}/{line}"
    payload = event.payload if isinstance(event.payload, dict) else {}
    raw = payload.get("raw_event")
    raw = raw if isinstance(raw, dict) else {}
    expected = raw.get("payload_sha256")
    expected = expected.lower() if isinstance(expected, str) and DIGEST.fullmatch(expected) else None
    refs = payload.get("evidence_refs")
    source = payload.get("source")
    source = source if isinstance(source, dict) else {}

    link_status = "linked"
    if row is None or row.raw_bytes is None:
        link_status = "missing"
    elif (
        row.status != "accepted"
        or row.canonical_event_id != event.id
        or payload.get("event_id") != str(event.id)
        or row.source_event_id != source.get("source_event_id")
        or row.source_instance_id != source.get("source_instance_id")
        or raw.get("raw_event_id") != evidence_id
        or raw.get("storage_ref") != storage_ref
        or not isinstance(refs, list)
        or evidence_id not in refs
        or expected is None
    ):
        link_status = "invalid_reference"

    return {
        "event_id": str(event.id),
        "evidence_id": evidence_id,
        "storage_ref": storage_ref,
        "line": line,
        "source_event_id": row.source_event_id if row else None,
        "source_instance_id": row.source_instance_id if row else None,
        "source_event_type": row.source_event_type if row else None,
        "expected_sha256": expected,
        "link_status": link_status,
    }


def _manifest(batch: SourceImportBatch, records: list[dict]) -> dict:
    linked = sum(row["link_status"] == "linked" for row in records)
    return {
        "batch_id": str(batch.id),
        "connector": batch.connector,
        "input_name": batch.input_name,
        "imported_at": timestamp(batch.imported_at),
        "canonical_events": len(records),
        "linked": linked,
        "source_coverage": linked / len(records) if records else None,
        "records": records,
    }


def evidence_manifest(session: Session, batch_id: UUID) -> dict | None:
    batch = session.get(SourceImportBatch, batch_id)
    if batch is None:
        return None
    records = [_reference(event, row) for event, row in batch_origins(session, batch.id)]
    return _manifest(batch, records)


def _check_bytes(raw: bytes | None, expected: str | None) -> dict:
    actual = sha256(raw).hexdigest() if raw is not None else None
    if actual is None:
        status = "missing"
    elif expected is None:
        status = "invalid_reference"
    else:
        status = "verified" if actual == expected else "hash_mismatch"
    return {"status": status, "actual_sha256": actual}


def _verification_report(run: EvidenceVerification) -> dict:
    return {
        "verification_id": str(run.id),
        "checked_at": timestamp(run.checked_at),
        **run.results,
    }


def verify_evidence(
    session: Session,
    batch_id: UUID,
    source_lines: Iterable[bytes] | None = None,
    *,
    source_name: str | None = None,
) -> dict | None:
    batch = session.get(SourceImportBatch, batch_id)
    if batch is None:
        return None

    candidates = enumerate(source_lines, start=1) if source_lines is not None else None
    records = []
    for event, row in batch_origins(session, batch.id):
        record = _reference(event, row)
        expected = record["expected_sha256"]
        stored = _check_bytes(row.raw_bytes if row else None, expected)
        record["stored"] = stored
        checks = [stored]
        if candidates is not None:
            source = next(
                (source_line_bytes(raw) for line, raw in candidates if line == record["line"]),
                None,
            )
            record["file"] = _check_bytes(source, expected)
            checks.append(record["file"])
        record["verified"] = (
            record["link_status"] == "linked" and all(check["status"] == "verified" for check in checks)
        )
        records.append(record)

    results = _manifest(batch, records)
    verified = sum(record["verified"] for record in records)
    failed = len(records) - verified
    results.update(
        compared_file=source_name,
        status="empty" if not records else "failed" if failed else "passed",
        verified=verified,
        failed=failed,
    )
    run = EvidenceVerification(id=uuid4(), batch_id=batch.id, checked_at=datetime.now(UTC), results=results)
    session.add(run)
    return _verification_report(run)


def evidence_report(session: Session, verification_id: UUID) -> dict | None:
    run = session.get(EvidenceVerification, verification_id)
    return _verification_report(run) if run is not None else None


def export_evidence(session: Session, event_id: UUID) -> bytes | None:
    origin = session.execute(
        _origin_query().where(CanonicalEvent.id == event_id)
    ).one_or_none()
    if origin is None:
        return None
    return verified_source_bytes(*origin)


def verified_source_bytes(event: CanonicalEvent, row: SourceImportRow | None) -> bytes:
    reference = _reference(event, row)
    raw = row.raw_bytes if row else None
    check = _check_bytes(raw, reference["expected_sha256"])
    if raw is None or reference["link_status"] != "linked" or check["status"] != "verified":
        raise EvidenceIntegrityError("Source evidence failed verification")
    return raw
