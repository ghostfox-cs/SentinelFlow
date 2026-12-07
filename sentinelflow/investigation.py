"""Read-only investigation views over saved graph snapshots and their sources."""

from collections import defaultdict
from datetime import datetime
from hashlib import sha256
from typing import Annotated
from uuid import UUID

from fastapi.responses import JSONResponse
from fastapi import APIRouter, Depends, HTTPException, Path, Query, Response
from sqlalchemy import Text, cast, func, or_, select
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Session

from sentinelflow.contracts import ContractError
from sentinelflow.evidence import (
    CanonicalIntegrityError, EvidenceIntegrityError, export_evidence, export_evidence_ref, inspect_evidence,
    require_canonical_integrity,
)
from sentinelflow.graph import export_graph_scenario, graph_snapshot
from sentinelflow.packages import export_investigation_package, verify_investigation_package
from sentinelflow.reasoner import latest_investigation
from sentinelflow.investigation_security import CASES_PATH, EVIDENCE_PATTERN, RESPONSE_HEADERS
from sentinelflow.models import EvidenceRecord, CanonicalEvent, GraphEdgeEvidence, GraphNode, GraphSnapshot, SourceImportBatch
from sentinelflow.serialization import timestamp
from sentinelflow.snapshots import SnapshotIntegrityError, require_frozen_snapshot, timeline_rows
from sentinelflow.web import Database

EvidenceRef = Annotated[str, Path(pattern=rf"^{EVIDENCE_PATTERN}$")]
PageLimit = Annotated[int, Query(ge=1, le=100)]
PageOffset = Annotated[int, Query(ge=0, le=2**31 - 1)]


def _private_response(response: Response) -> None:
    response.headers.update(RESPONSE_HEADERS)


router = APIRouter(prefix=CASES_PATH, tags=["investigation"], dependencies=[Depends(_private_response)])


def _case_summary(snapshot_id: UUID, created_at: datetime, details: dict) -> dict:
    path = f"{CASES_PATH}/{snapshot_id}"
    return {
        "snapshot_id": str(snapshot_id),
        "case_id": details["case_id"],
        "batch_ids": details["batch_ids"],
        "created_at": timestamp(created_at),
        "graph_version": details["graph_version"],
        "snapshot_status": details.get("snapshot_status", "legacy_partial"),
        "gap_count": len(details["gaps"]),
        "links": {"case": path, "timeline": f"{path}/timeline", "graph": f"{path}/graph"},
    }


def _case(session: Session, snapshot_id: UUID) -> GraphSnapshot:
    snapshot = session.get(GraphSnapshot, snapshot_id)
    principal = session.info.get("investigation_principal")
    if snapshot is None or (principal is not None and not principal.allows(snapshot.id, snapshot.details["case_id"])):
        raise HTTPException(status_code=404, detail="Case snapshot not found")
    return snapshot


def _verified_graph(session, snapshot_id):
    try:
        return graph_snapshot(session, snapshot_id)
    except SnapshotIntegrityError as error:
        _audit_reason(session, str(error))
        raise HTTPException(status_code=409, detail=str(error), headers=RESPONSE_HEADERS) from error


def _evidence_links(snapshot_id: UUID, ref: str) -> dict:
    path = f"{CASES_PATH}/{snapshot_id}/evidence/{ref}"
    return {"detail": path, "raw": f"{path}/raw"}


@router.get("")
def list_cases(session: Database, limit: PageLimit = 50, offset: PageOffset = 0) -> dict:
    """List saved case snapshots in reverse creation order."""
    statement = select(GraphSnapshot.id, GraphSnapshot.created_at, GraphSnapshot.details)
    principal = session.info.get("investigation_principal")
    if principal is not None and not principal.all_cases:
        statement = statement.where(or_(
            GraphSnapshot.id.in_(principal.snapshot_ids),
            GraphSnapshot.details["case_id"].astext.in_(principal.case_ids),
        ))
    rows = session.execute(
        statement.order_by(GraphSnapshot.created_at.desc(), GraphSnapshot.id.desc())
        .offset(offset).limit(limit + 1)
    ).all()
    return {
        "items": [_case_summary(*row) for row in rows[:limit]],
        "next_offset": offset + limit if len(rows) > limit else None,
    }


@router.get("/{snapshot_id}")
def case_detail(snapshot_id: UUID, session: Database) -> dict:
    """Read case metadata and links for an exact graph snapshot."""
    snapshot = _case(session, snapshot_id)
    graph = _verified_graph(session, snapshot_id)
    return {
        **_case_summary(snapshot.id, snapshot.created_at, snapshot.details),
        "gaps": graph["gaps"],
        "snapshot_sha256": graph["snapshot_sha256"],
        "supersedes_snapshot_id": graph.get("supersedes_snapshot_id"),
    }


def _timeline_entities(session: Session, snapshot_id: UUID, ids: set[str]) -> dict[str, list[str]]:
    by_event = defaultdict(list)
    if ids:
        details = session.scalars(select(GraphNode.details).where(
            GraphNode.snapshot_id == snapshot_id,
            GraphNode.details["event_ids"].has_any(cast(sorted(ids), ARRAY(Text))),
        ))
        for node in details:
            for event_id in ids.intersection(node["event_ids"]):
                by_event[event_id].append(node["entity_id"])
    return by_event


@router.get("/{snapshot_id}/timeline")
def timeline(snapshot_id: UUID, session: Database, limit: PageLimit = 50, offset: PageOffset = 0) -> dict:
    """Read canonical events in the selected batches in UTC occurrence order."""
    snapshot = _case(session, snapshot_id)
    graph = _verified_graph(session, snapshot_id)
    if graph["snapshot_status"] == "frozen":
        rows = timeline_rows(session, snapshot_id, offset=offset, limit=limit + 1)
        items = [
            {**item, "evidence_links": _evidence_links(snapshot_id, item["evidence_ref"])}
            for _, item in rows[:limit]
        ]
        return {"snapshot_id": str(snapshot_id), "items": items,
                "next_offset": offset + limit if len(rows) > limit else None}
    batches = [UUID(value) for value in snapshot.details["batch_ids"]]
    events = select(CanonicalEvent).where(CanonicalEvent.origin_batch_id.in_(batches)).execution_options(yield_per=500)
    for event in session.scalars(events):
        _verified_canonical_payload(session, event)
    occurred_at = CanonicalEvent.payload["time"]["event_time"].astext
    # Canonical times are UTC and have no insignificant trailing fractional zeros.
    seconds = func.left(occurred_at, 19).collate("C")
    fraction = func.split_part(func.rtrim(occurred_at, "Z"), ".", 2).collate("C")
    rows = session.execute(
        select(
            CanonicalEvent.id, CanonicalEvent.origin_batch_id, CanonicalEvent.origin_line_number,
            CanonicalEvent.payload["event_type"].astext.label("event_type"),
            occurred_at.label("occurred_at"),
            CanonicalEvent.payload["source"]["source_type"].astext.label("source_type"),
        ).where(CanonicalEvent.origin_batch_id.in_(batches))
        .order_by(seconds.asc().nulls_last(), fraction, CanonicalEvent.id)
        .offset(offset).limit(limit + 1)
    ).all()
    events = rows[:limit]
    entity_ids = _timeline_entities(session, snapshot_id, {str(event.id) for event in events})
    unverified = {
        event_id
        for gap in snapshot.details["gaps"] if gap["reason"] == "unverified_source_evidence"
        for event_id in gap["event_ids"]
    }
    items = []
    for event in events:
        event_id = str(event.id)
        ref = f"{event.origin_batch_id}:{event.origin_line_number}"
        items.append({
            "event_id": event_id,
            "event_type": event.event_type,
            "occurred_at": event.occurred_at,
            "source_type": event.source_type,
            "entity_ids": sorted(entity_ids[event_id]),
            "evidence_ref": ref,
            "evidence_status_at_build": "unverified" if event_id in unverified else "verified",
            "evidence_links": _evidence_links(snapshot_id, ref),
        })
    return {"snapshot_id": str(snapshot_id), "items": items, "next_offset": offset + limit if len(rows) > limit else None}


@router.get("/{snapshot_id}/graph")
def case_graph(snapshot_id: UUID, session: Database) -> dict:
    """Read the nodes, edges and navigable evidence of a saved graph."""
    _case(session, snapshot_id)
    graph = _verified_graph(session, snapshot_id)
    if graph is None:
        raise HTTPException(status_code=404, detail="Case snapshot not found")
    return {
        **graph,
        "evidence": [
            {**item, "links": _evidence_links(snapshot_id, item["evidence_ref"])}
            for item in graph["evidence"]
        ],
    }


def _evidence_record(session: Session, snapshot: GraphSnapshot, ref: str) -> dict:
    record = session.scalar(select(GraphEdgeEvidence.details).where(
        GraphEdgeEvidence.snapshot_id == snapshot.id, GraphEdgeEvidence.evidence_ref == ref,
    ).limit(1))
    if record is not None:
        return record

    # A timeline can include valid observations that did not support an edge.
    scenario = snapshot.details["scenario"]
    if scenario is not None and scenario["evidence_ref"] == ref:
        return {"kind": "scenario", **scenario}
    if not ref.startswith("scenario:"):
        batch_id, line = ref.rsplit(":", 1)
        if batch_id in snapshot.details["batch_ids"] and int(line) <= 2**31 - 1:
            row = session.execute(
                select(
                    CanonicalEvent, SourceImportBatch.input_name, SourceImportBatch.connector,
                )
                .join(SourceImportBatch, SourceImportBatch.id == CanonicalEvent.origin_batch_id)
                .where(
                    CanonicalEvent.origin_batch_id == UUID(batch_id),
                    CanonicalEvent.origin_line_number == int(line),
                )
            ).one_or_none()
            if row is not None:
                event, input_name, connector = row
                payload = _verified_canonical_payload(session, event)
                return {
                    "kind": "event", "evidence_ref": ref, "event_id": str(event.id),
                    "batch_id": batch_id, "line": event.origin_line_number,
                    "input_name": input_name, "connector": connector,
                    "sha256": payload["raw_event"]["payload_sha256"],
                }
            entry = session.get(EvidenceRecord, ref)
            if (entry is not None and entry.batch_id == UUID(batch_id) and entry.line_number == int(line)
                    and entry.manifest.get("disposition") != "rejected"):
                return {"kind": "source_row", "evidence_ref": ref, "sha256": entry.manifest["byte_sha256"]}
    raise HTTPException(status_code=404, detail="Evidence not found in case")


def _verified_canonical_payload(session, event):
    try:
        require_canonical_integrity(event)
    except CanonicalIntegrityError as error:
        _audit_reason(session, str(error))
        raise HTTPException(status_code=409, detail=str(error), headers=RESPONSE_HEADERS) from error
    return event.payload


def _audit_reason(session, reason):
    state = session.info.get("investigation_state")
    if state is not None:
        state.investigation_reason = reason


def _read_evidence(session: Session, snapshot_id: UUID, ref: str) -> tuple[dict, bytes | None]:
    snapshot = _case(session, snapshot_id)
    principal = session.info.get("investigation_principal")
    audit = {"actor": principal.name if principal else "api",
             "request_id": session.info.get("investigation_request_id")}
    graph = _verified_graph(session, snapshot_id)
    frozen = next((item for item in graph.get("input_manifest", {}).get("evidence_index", [])
                   if item["evidence_ref"] == ref), None)
    if snapshot.snapshot_sha256 and frozen is None:
        raise HTTPException(status_code=404, detail="Evidence not found in case")
    if frozen:
        record = next((item for item in graph["evidence"] if item["evidence_ref"] == ref), None)
        if record is None:
            if ref.startswith("scenario:"):
                record = {"kind": "scenario", **graph["scenario"]}
            else:
                origin = frozen["origin"] or {}
                record = {
                    "kind": "event" if frozen["disposition"] == "accepted" else "source_row",
                    "evidence_ref": ref, "event_id": frozen["event_id"], "sha256": frozen["byte_sha256"],
                    **{key: origin[key] for key in ("batch_id", "line", "input_name", "connector") if key in origin},
                }
        catalog, raw = inspect_evidence(session, ref, expected_bytes=frozen["byte_sha256"],
                                        expected_manifest=frozen["manifest_sha256"], **audit)
        if frozen["manifest_sha256"] is None or frozen["byte_sha256"] is None:
            raw = None
        status = ("verified" if raw is not None else
                  "failed" if catalog and catalog["integrity"] == "mismatch" else "missing")
    else:
        record = _evidence_record(session, snapshot, ref)
        catalog, _ = inspect_evidence(session, ref, expected_bytes=record["sha256"], **audit)
        try:
            if record["kind"] == "scenario":
                raw = export_graph_scenario(session, snapshot_id)
            elif record["kind"] == "event":
                raw = export_evidence(session, UUID(record["event_id"]))
            else:
                raw = export_evidence_ref(session, ref)
        except EvidenceIntegrityError:
            raw, status = None, "failed"
        else:
            if raw is None:
                status = "missing"
            elif sha256(raw).hexdigest() == (record["sha256"] or "").lower():
                status = "verified"
            else:
                raw, status = None, "failed"
        if catalog and catalog["integrity"] != "verified":
            raw, status = None, "failed" if catalog["integrity"] == "mismatch" else "missing"
    if raw is None:
        _audit_reason(session, (catalog and catalog["reason"]) or "evidence_unavailable")
    return {**record, "integrity_status": status, "catalog": catalog, "at_build": frozen,
            "links": _evidence_links(snapshot_id, ref)}, raw


@router.get("/{snapshot_id}/evidence/{evidence_ref}", responses={404: {"description": "Case or evidence not found"}})
def evidence_detail(snapshot_id: UUID, evidence_ref: EvidenceRef, session: Database) -> dict:
    """Read evidence provenance and the result of a fresh integrity check."""
    details, _ = _read_evidence(session, snapshot_id, evidence_ref)
    return details


@router.get(
    "/{snapshot_id}/evidence/{evidence_ref}/raw",
    response_class=Response,
    responses={
        200: {"content": {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}},
        404: {"description": "Case or evidence not found"},
        409: {"description": "Evidence is missing or failed integrity verification"},
    },
)
def evidence_raw(snapshot_id: UUID, evidence_ref: EvidenceRef, session: Database) -> Response:
    """Download byte-exact original evidence after verification."""
    details, raw = _read_evidence(session, snapshot_id, evidence_ref)
    if raw is None:
        return JSONResponse({"detail": f"Evidence integrity status: {details['integrity_status']}"},
                            status_code=409, headers=RESPONSE_HEADERS)
    return Response(
        content=raw, media_type="application/octet-stream",
        headers={**RESPONSE_HEADERS, "Content-Disposition": 'attachment; filename="evidence.bin"'},
    )


def _latest_run(session: Session, snapshot_id: UUID, run_id: UUID | None = None) -> dict:
    _case(session, snapshot_id)
    try:
        require_frozen_snapshot(graph_snapshot(session, snapshot_id))
        run = latest_investigation(session, snapshot_id, run_id=run_id)
    except SnapshotIntegrityError as error:
        _audit_reason(session, str(error))
        raise HTTPException(status_code=409, detail=str(error), headers=RESPONSE_HEADERS) from error
    if run is None:
        raise HTTPException(status_code=404, detail="No investigation run found for case snapshot")
    return run


@router.get("/{snapshot_id}/hypotheses", responses={404: {"description": "Case or investigation not found"}})
def case_hypotheses(snapshot_id: UUID, session: Database) -> dict:
    """Read competing hypotheses from the latest investigation run for this snapshot."""
    run = _latest_run(session, snapshot_id)
    return {"run_id": run["run_id"], "snapshot_id": str(snapshot_id), "items": run["hypotheses"]}


@router.get("/{snapshot_id}/claims", responses={404: {"description": "Case or investigation not found"}})
def case_claims(snapshot_id: UUID, session: Database) -> dict:
    """Read evidence-grounded claims from the latest investigation run for this snapshot."""
    run = _latest_run(session, snapshot_id)
    return {"run_id": run["run_id"], "snapshot_id": str(snapshot_id), "items": run["claims"]}


@router.get("/{snapshot_id}/sufficiency", responses={404: {"description": "Case or investigation not found"}})
def case_sufficiency(snapshot_id: UUID, session: Database) -> dict:
    """Read the deterministic sufficiency decision for the latest investigation run."""
    run = _latest_run(session, snapshot_id)
    return run["sufficiency"]


@router.get("/{snapshot_id}/package", responses={404: {"description": "Case or investigation not found"}})
def case_package(snapshot_id: UUID, session: Database) -> dict:
    """Export the reproducible Phase 2 investigation package for this snapshot."""
    _case(session, snapshot_id)
    try:
        package = export_investigation_package(session, snapshot_id)
    except SnapshotIntegrityError as error:
        _audit_reason(session, str(error))
        raise HTTPException(status_code=409, detail=str(error), headers=RESPONSE_HEADERS) from error
    if package is None:
        raise HTTPException(status_code=404, detail="No investigation package found for case snapshot")
    return package


@router.get("/{snapshot_id}/analysis")
def case_analysis(snapshot_id: UUID, session: Database) -> dict:
    """Read the conclusion and claims from the same investigation run."""
    run = _latest_run(session, snapshot_id)
    return {key: run[key] for key in ("run_id", "sufficiency", "hypotheses", "claims")}


@router.get("/{snapshot_id}/report")
def case_report(snapshot_id: UUID, session: Database, expected_run_id: UUID | None = None) -> dict:
    """Read the regenerated and verified report for the latest investigation."""
    try:
        package = case_package(snapshot_id, session)
        verification = verify_investigation_package(package)
    except ContractError as error:
        _audit_reason(session, "investigation_report_verification_failed")
        raise HTTPException(status_code=409, detail="Investigation report failed verification") from error
    if expected_run_id is not None and str(expected_run_id) != package["run_id"]:
        _audit_reason(session, "investigation_run_changed")
        raise HTTPException(status_code=409, detail="Investigation run changed")
    if not verification["passed"] or verification["report_verified"] is not True:
        _audit_reason(session, "investigation_report_verification_failed")
        raise HTTPException(status_code=409, detail="Investigation report failed verification")
    return {
        "snapshot_id": package["snapshot_id"],
        "run_id": package["run_id"],
        "package_sha256": package["package_sha256"],
        "report_markdown": package["report_markdown"],
        "verification": verification,
    }
