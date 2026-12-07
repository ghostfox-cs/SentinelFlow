"""Case-scoped human evaluation against an immutable investigation run."""

from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from sentinelflow.investigation import _latest_run, _private_response, _read_evidence, _verified_graph
from sentinelflow.investigation_security import EVIDENCE_PATTERN, REVIEWS_PATH
from sentinelflow.models import ReviewDecision, ReviewSubmission, SnapshotTimeline
from sentinelflow.serialization import timestamp
from sentinelflow.web import Database, ReviewDatabase, require_local_post

router = APIRouter(prefix=REVIEWS_PATH, tags=["reviews"], dependencies=[Depends(_private_response)])
CAUSAL_RECOMMENDATION = "verify causal linkage between temporally adjacent cross-source events"
SMTP_TARGET = "gap:smtp_acceptance_unobserved"
CAUSAL_TARGET = "relation:cross_source_causality"
EvidenceRef = Annotated[str, StringConstraints(pattern=rf"^{EVIDENCE_PATTERN}$", max_length=256)]
ReviewNote = Annotated[str, StringConstraints(strip_whitespace=True, min_length=12, max_length=4000)]


class SubmissionInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    run_id: UUID
    target: str = Field(max_length=160)
    finding: Literal["supported", "contradicted", "insufficient"]
    notes: ReviewNote
    evidence_refs: list[EvidenceRef] = Field(max_length=8)


class DecisionInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: UUID
    outcome: Literal["accept", "return"]
    notes: ReviewNote


def _targets(sufficiency):
    targets = {f"check:{key}": value for key, value in sufficiency["checklist"].items()}
    targets.update({f"gap:{key}": False for key in sufficiency["blocking_gaps"]})
    if CAUSAL_RECOMMENDATION in sufficiency["recommended_evidence"]:
        targets[CAUSAL_TARGET] = False
    return targets


def _review_actor(session, action):
    principal = session.info.get("investigation_principal")
    if principal is None or action not in principal.actions:
        raise HTTPException(403, "Review requires a named account with the assigned role")
    return principal.name


def _current_run(session, snapshot_id, run_id):
    run = _latest_run(session, snapshot_id)
    if run["run_id"] != str(run_id):
        raise HTTPException(409, "Investigation run changed")
    return run


def _check_evidence(session, snapshot_id, target, finding, evidence_refs):
    if len(set(evidence_refs)) != len(evidence_refs):
        raise HTTPException(422, "Review evidence references must be unique")
    if finding != "insufficient" and not evidence_refs:
        raise HTTPException(422, "This finding requires verified evidence")
    for ref in evidence_refs:
        details, _ = _read_evidence(session, snapshot_id, ref)
        if details["integrity_status"] != "verified":
            raise HTTPException(409, "Review evidence failed integrity verification")
    if finding != "supported" or target not in {SMTP_TARGET, CAUSAL_TARGET}:
        return
    rows = list(session.scalars(select(SnapshotTimeline.details).where(
        SnapshotTimeline.snapshot_id == snapshot_id,
        SnapshotTimeline.details["evidence_ref"].astext.in_(evidence_refs),
    )))
    if target == SMTP_TARGET:
        graph = _verified_graph(session, snapshot_id)
        scoped_refs = {
            ref for edge in graph["edges"] if edge["type"] == "smtp_accepted_for"
            for ref in edge["evidence_refs"]
        }
        if not any(item["event_type"] == "email.delivery_accepted" and item["evidence_ref"] in scoped_refs
                   for item in rows):
            raise HTTPException(422, "A scoped SMTP acceptance record is required")
    elif len({item["source_type"] for item in rows}) < 2:
        raise HTTPException(422, "Causal review requires records from two different sources")


def _submission(row, decision=None):
    return {
        "id": str(row.id), "target": row.target, "finding": row.finding, "notes": row.notes,
        "evidence_refs": row.evidence_refs, "actor": row.actor, "created_at": timestamp(row.created_at),
        "decision": {
            "outcome": decision.outcome, "notes": decision.notes, "actor": decision.actor,
            "created_at": timestamp(decision.created_at),
        } if decision else None,
    }


@router.get("/{snapshot_id}")
def list_reviews(snapshot_id: UUID, request: Request, session: Database, run_id: UUID | None = None) -> dict:
    run = _latest_run(session, snapshot_id, run_id)
    principal = session.info.get("investigation_principal")
    write_enabled = request.app.state.review_sessions is not None
    rows = session.execute(
        select(ReviewSubmission, ReviewDecision)
        .outerjoin(ReviewDecision, ReviewDecision.submission_id == ReviewSubmission.id)
        .where(ReviewSubmission.run_id == UUID(run["run_id"]))
        .order_by(ReviewSubmission.created_at.desc(), ReviewSubmission.id.desc())
    )
    return {
        "run_id": run["run_id"], "targets": _targets(run["sufficiency"]),
        "items": [_submission(submission, decision) for submission, decision in rows],
        "account": {"name": principal.name, "role": principal.role} if principal else None,
        "write_enabled": write_enabled,
        "can_submit": write_enabled and principal is not None and "review:submit" in principal.actions,
        "can_decide": write_enabled and principal is not None and "review:decide" in principal.actions,
    }


@router.post("/{snapshot_id}", status_code=201, dependencies=[Depends(require_local_post)])
def submit_review(snapshot_id: UUID, body: SubmissionInput, session: ReviewDatabase) -> dict:
    actor = _review_actor(session, "review:submit")
    run = _current_run(session, snapshot_id, body.run_id)
    if body.target not in _targets(run["sufficiency"]):
        raise HTTPException(422, "Unknown review item for this investigation")
    _check_evidence(session, snapshot_id, body.target, body.finding, body.evidence_refs)
    values = {**body.model_dump(), "actor": actor}
    session.execute(insert(ReviewSubmission).values(**values, created_at=datetime.now(UTC)).on_conflict_do_nothing())
    row = session.get(ReviewSubmission, body.id)
    if any(getattr(row, name) != value for name, value in values.items()):
        raise HTTPException(409, "Review submission ID conflict")
    return _submission(row, session.get(ReviewDecision, row.id))


@router.post("/{snapshot_id}/{submission_id}/decision", dependencies=[Depends(require_local_post)])
def decide_review(snapshot_id: UUID, submission_id: UUID, body: DecisionInput, session: ReviewDatabase) -> dict:
    actor = _review_actor(session, "review:decide")
    _current_run(session, snapshot_id, body.run_id)
    proposal = session.get(ReviewSubmission, submission_id)
    if proposal is None or proposal.run_id != body.run_id:
        raise HTTPException(404, "Review submission not found")
    if proposal.actor == actor:
        raise HTTPException(403, "A different account must review this submission")
    if body.outcome == "accept":
        _check_evidence(session, snapshot_id, proposal.target, proposal.finding, proposal.evidence_refs)
    values = {"submission_id": submission_id, "outcome": body.outcome, "notes": body.notes, "actor": actor}
    session.execute(insert(ReviewDecision).values(**values, created_at=datetime.now(UTC)).on_conflict_do_nothing())
    decision = session.get(ReviewDecision, submission_id)
    if any(getattr(decision, name) != value for name, value in values.items()):
        raise HTTPException(409, "Review decision already recorded")
    return _submission(proposal, decision)
