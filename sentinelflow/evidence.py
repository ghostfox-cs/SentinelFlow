"""Resolve and verify the original source rows of canonical events."""

import re
from collections.abc import Iterable
from datetime import UTC, datetime
from hashlib import sha256
from itertools import islice
from uuid import UUID, uuid4

from sqlalchemy import and_, insert, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from sentinelflow.evidence_manifest import manifest_digest, scenario_manifest, source_manifest
from sentinelflow.models import (
    CanonicalEvent, EvidenceAudit, EvidenceRecord, EvidenceVerification, SourceImportBatch, SourceImportRow,
)
from sentinelflow.serialization import canonical_payload_digest, source_line_bytes, timestamp

DIGEST = re.compile(r"[0-9a-fA-F]{64}")


class EvidenceIntegrityError(ValueError):
    """The selected bytes do not match the canonical evidence reference."""


class CanonicalIntegrityError(EvidenceIntegrityError):
    """A normalized event does not match its recorded content digest."""


def canonical_integrity(event: CanonicalEvent) -> dict:
    expected = event.canonical_payload_sha256
    actual = canonical_payload_digest(event.id, event.origin_batch_id, event.origin_line_number, event.payload)
    return {
        "status": "verified" if expected == actual else "mismatch",
        "expected_sha256": expected,
        "actual_sha256": actual,
        "digest_origin": event.canonical_digest_origin,
    }


def require_canonical_integrity(event: CanonicalEvent) -> None:
    if canonical_integrity(event)["status"] != "verified":
        raise CanonicalIntegrityError("canonical_payload_digest_mismatch")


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
    return {**_manifest(batch, records), "catalog": _batch_catalog(session, batch_id)}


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

    records = []
    for event, row in batch_origins(session, batch.id):
        record = _reference(event, row)
        expected = record["expected_sha256"]
        stored = _check_bytes(row.raw_bytes if row else None, expected)
        integrity = canonical_integrity(event)
        record["stored"] = stored
        record["canonical_integrity"] = integrity
        record["verified"] = (
            record["link_status"] == "linked" and stored["status"] == "verified"
            and integrity["status"] == "verified"
        )
        records.append(record)

    results = _manifest(batch, records)
    run_id = uuid4()
    checked_catalog = [
        (entry.line_number, inspect_evidence(session, entry.evidence_ref, actor="cli", request_id=str(run_id))[0])
        for entry in sorted(_catalog_rows(session, batch_id), key=lambda item: item.evidence_ref)
    ]
    if source_lines is not None:
        _compare_source_lines(source_lines, records, checked_catalog)
    results["catalog"] = [detail for _, detail in sorted(checked_catalog)]
    by_ref = {item["evidence_ref"]: item for item in results["catalog"]}
    for record in records:
        item = by_ref.get(record["evidence_id"])
        if item is not None:
            record["verified"] = record["verified"] and item["integrity"] == "verified"
    has_evidence = bool(records) or any(
        item["disposition"] == "rejected" for item in results["catalog"]
    )
    catalog_failed = any(
        item["integrity"] != "verified" or item.get("file", {}).get("status", "verified") != "verified"
        for item in results["catalog"]
    )
    verified = sum(record["verified"] for record in records)
    failed = len(records) - verified
    results.update(
        compared_file=source_name,
        status=("failed" if failed or catalog_failed else "passed") if has_evidence else "empty",
        verified=verified,
        failed=failed,
    )
    run = EvidenceVerification(id=run_id, batch_id=batch.id, checked_at=datetime.now(UTC), results=results)
    session.add(run)
    return _verification_report(run)


def _compare_source_lines(source_lines, records, catalog):
    checks = {}
    for record in records:
        checks.setdefault(record["line"], []).append((record, record["expected_sha256"]))
    for line, item in catalog:
        checks.setdefault(line, []).append((item, item.get("byte_sha256")))

    for line, raw in enumerate(islice(source_lines, max(checks, default=0)), start=1):
        for item, expected in checks.pop(line, ()):
            item["file"] = _check_bytes(source_line_bytes(raw), expected)
    for pending in checks.values():
        for item, expected in pending:
            item["file"] = _check_bytes(None, expected)
    for record in records:
        record["verified"] &= record["file"]["status"] == "verified"


def evidence_report(session: Session, verification_id: UUID) -> dict | None:
    run = session.get(EvidenceVerification, verification_id)
    return _verification_report(run) if run is not None else None


def export_evidence(session: Session, event_id: UUID) -> bytes | None:
    origin = session.execute(
        _origin_query().where(CanonicalEvent.id == event_id)
    ).one_or_none()
    if origin is None:
        return None
    return verified_source_bytes(session, *origin)


def verified_source_bytes(session: Session, event: CanonicalEvent, row: SourceImportRow | None) -> bytes:
    require_canonical_integrity(event)
    reference = _reference(event, row)
    raw = row.raw_bytes if row else None
    check = _check_bytes(raw, reference["expected_sha256"])
    if raw is None or reference["link_status"] != "linked" or check["status"] != "verified":
        raise EvidenceIntegrityError("Source evidence failed verification")
    return export_evidence_ref(session, reference["evidence_id"])


def _catalog_rows(session, batch_id):
    return session.scalars(select(EvidenceRecord).where(EvidenceRecord.batch_id == batch_id)
                           .order_by(EvidenceRecord.line_number))


def _batch_catalog(session, batch_id):
    return [{**entry.manifest, "manifest_sha256": entry.manifest_sha256, "availability": entry.availability}
            for entry in _catalog_rows(session, batch_id)]


def stage_source_evidence(session, batch, line, row, *, conflicts_with_ref, content_digest):
    raw = row["raw_bytes"]
    manifest, availability = source_manifest(batch, line, row, raw, conflict_ref=conflicts_with_ref, content_digest=content_digest)
    # An explicit purge covers repeat observations of the same logical source payload.
    event_id = row.get("canonical_event_id")
    if event_id is not None:
        retired = session.scalar(select(EvidenceRecord.evidence_ref).where(
            EvidenceRecord.event_id == event_id,
            EvidenceRecord.manifest["content_sha256"].astext == manifest["content_sha256"],
            EvidenceRecord.availability == "purged",
        ).limit(1))
        if retired is not None:
            row.update(raw_bytes=None, payload=None)
            availability = "purged"
    session.execute(insert(EvidenceRecord).values(
        evidence_ref=manifest["evidence_ref"], batch_id=batch.id, line_number=line,
        event_id=event_id, manifest=manifest,
        manifest_sha256=manifest_digest(manifest), availability=availability, hold=False,
    ))


def stage_scenario_evidence(session, ref, input_name, raw):
    manifest = scenario_manifest(ref, input_name, raw, datetime.now(UTC))
    session.execute(pg_insert(EvidenceRecord).values(
        evidence_ref=ref, manifest=manifest, manifest_sha256=manifest_digest(manifest),
        availability="retained", hold=False, scenario_bytes=raw,
    ).on_conflict_do_nothing(index_elements=[EvidenceRecord.evidence_ref]))


def _audit(session, record, action, actor, reason, result, request_id):
    session.add(EvidenceAudit(
        id=uuid4(), evidence_ref=record.evidence_ref, at=datetime.now(UTC),
        action=action, actor=actor, reason=reason, result=result, request_id=request_id,
    ))


def _lock_evidence(session, ref, *, shared):
    function = "pg_advisory_xact_lock_shared" if shared else "pg_advisory_xact_lock"
    session.execute(text(f"SELECT {function}(hashtextextended(:ref, 13))"), {"ref": ref})


def inspect_evidence(session, ref, *, expected_manifest=None, expected_bytes=None,
                     actor=None, request_id=None):
    _lock_evidence(session, ref, shared=True)
    record = session.get(EvidenceRecord, ref, populate_existing=True)
    if record is None:
        return None, None
    manifest = record.manifest if isinstance(record.manifest, dict) else {}
    raw = None
    actual = None
    origin = manifest.get("origin")
    origin = origin if isinstance(origin, dict) else {}
    manifest_valid = (
        manifest_digest(manifest) == record.manifest_sha256
        and (expected_manifest is None or expected_manifest == record.manifest_sha256)
        and manifest.get("evidence_ref") == record.evidence_ref
        and manifest.get("event_id") == (str(record.event_id) if record.event_id else None)
        and origin.get("batch_id") == (str(record.batch_id) if record.batch_id else None)
        and origin.get("line") == record.line_number
    )
    if not manifest_valid:
        integrity, reason = "mismatch", "manifest_digest_mismatch"
    elif record.availability != "retained":
        integrity, reason = "unavailable", record.availability
    else:
        raw = record.scenario_bytes
        if record.batch_id is not None:
            row, batch = session.execute(
                select(SourceImportRow, SourceImportBatch)
                .join(SourceImportBatch, SourceImportBatch.id == SourceImportRow.batch_id)
                .where(SourceImportRow.batch_id == record.batch_id, SourceImportRow.line_number == record.line_number)
            ).one()
            rejection = {"error_code": row.error_code, "reason": row.reason} if row.status == "rejected" else None
            if (origin.get("connector"), origin.get("input_name"), origin.get("at"), origin.get("source_event_id"),
                origin.get("source_instance_id"), origin.get("source_event_type"), manifest.get("disposition"),
                record.event_id, manifest.get("rejection")) != (
                batch.connector, batch.input_name, timestamp(batch.imported_at), row.source_event_id,
                row.source_instance_id, row.source_event_type, row.status, row.canonical_event_id, rejection,
            ) or ("identity" in origin and origin["identity"] != row.source_identity):
                integrity, reason = "mismatch", "manifest_origin_mismatch"
                raw = None
            else:
                raw = row.raw_bytes
                integrity, reason = _check_catalog_bytes(raw, manifest, expected_bytes)
        else:
            integrity, reason = _check_catalog_bytes(raw, manifest, expected_bytes)
        actual = sha256(raw).hexdigest() if raw is not None else None
    result = {"integrity": integrity, "reason": reason, "actual_sha256": actual}
    details = {
        **manifest, "evidence_ref": record.evidence_ref, "manifest_sha256": record.manifest_sha256,
        "availability": record.availability,
        "retention_until": timestamp(record.retention_until) if record.retention_until else None,
        "hold": record.hold, **result,
    }
    if actor is not None:
        _audit(session, record, "verify", actor, "Evidence integrity check", result, request_id or str(uuid4()))
    return details, raw if integrity == "verified" else None


def _check_catalog_bytes(raw, manifest, expected_bytes):
    if raw is None:
        return "unavailable", "storage_missing"
    expected = manifest["byte_sha256"]
    if (len(raw) != manifest["size_bytes"] or sha256(raw).hexdigest() != expected
            or (expected_bytes is not None and expected != expected_bytes)):
        return "mismatch", "byte_digest_mismatch"
    return "verified", None


def export_evidence_ref(session, ref):
    details, raw = inspect_evidence(session, ref)
    if details is not None and raw is None:
        raise EvidenceIntegrityError(details["reason"])
    return raw


def catalog_detail(session, ref):
    return inspect_evidence(session, ref, actor="cli")[0]


def lifecycle_audit(session, ref):
    if session.get(EvidenceRecord, ref) is None:
        return None
    return {"evidence_ref": ref, "records": [
        {"at": timestamp(entry.at), "actor": entry.actor, "action": entry.action,
         "reason": entry.reason, "result": entry.result, "request_id": entry.request_id}
        for entry in session.scalars(select(EvidenceAudit).where(EvidenceAudit.evidence_ref == ref)
                                     .order_by(EvidenceAudit.at, EvidenceAudit.id))
    ]}


def change_evidence(session, ref, action, *, actor, reason, retention_until=None, backup_expires_at=None):
    if not actor.strip() or not reason.strip():
        raise EvidenceIntegrityError("An actor and reason are required")
    # Serialize purges with ingestion, including the duplicate lookup.
    session.execute(text("LOCK TABLE canonical_events IN SHARE ROW EXCLUSIVE MODE"))
    record = session.get(EvidenceRecord, ref)
    if record is None:
        return None
    records = [record]
    now = datetime.now(UTC)
    if action == "purge":
        content = record.manifest.get("content_sha256")
        if record.event_id and content:
            records = list(session.scalars(select(EvidenceRecord).where(
                EvidenceRecord.event_id == record.event_id,
                EvidenceRecord.manifest["content_sha256"].astext == content,
            ).order_by(EvidenceRecord.evidence_ref)))
        blocked = any(item.hold or (item.retention_until and item.retention_until > now) for item in records)
    elif action in {"restrict", "restore"}:
        blocked = record.availability != {"restrict": "retained", "restore": "restricted"}[action]
    else:
        blocked = False

    for item in records:
        _lock_evidence(session, item.evidence_ref, shared=False)
    request_id = str(uuid4())
    if blocked:
        outcome = {"status": "denied", "availability": record.availability}
        _audit(session, record, action, actor, reason, outcome, request_id)
        return {**outcome, "request_id": request_id}

    for item in records:
        if action == "purge":
            if item.batch_id is not None:
                row = session.get(SourceImportRow, (item.batch_id, item.line_number))
                row.raw_bytes = row.payload = None
            item.scenario_bytes = None
            item.availability = "purged"
        elif action == "restrict":
            item.availability = "restricted"
        elif action == "restore":
            item.availability = "retained"
        elif action == "retention":
            item.retention_until = retention_until
        elif action in {"hold", "release"}:
            item.hold = action == "hold"
        else:
            raise ValueError("Unsupported lifecycle action")
        outcome = {"status": "applied", "availability": item.availability, "hold": item.hold,
                   "retention_until": timestamp(item.retention_until) if item.retention_until else None}
        if action == "purge":
            outcome["backup_expires_at"] = timestamp(backup_expires_at) if backup_expires_at else None
        _audit(session, item, action, actor, reason, outcome, request_id)
    session.flush()
    return {"status": "applied", "evidence_ref": ref, "affected": len(records), "request_id": request_id}
