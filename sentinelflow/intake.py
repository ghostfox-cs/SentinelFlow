"""Local case intake. Each module supplies sources and produces an investigated snapshot."""

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, StringConstraints, field_validator
from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from sentinelflow import lab
from sentinelflow.contracts import ContractError
from sentinelflow.entities import parse_scenario
from sentinelflow.evidence import EvidenceIntegrityError
from sentinelflow.graph import build_graph
from sentinelflow.ingestion import CONNECTORS, stage_import
from sentinelflow.investigation_security import RESPONSE_HEADERS
from sentinelflow.models import Campaign, CaseSubmission
from sentinelflow.reasoner import run_investigation
from sentinelflow.replay import REFERENCE_CASE
from sentinelflow.serialization import json_line, timestamp
from sentinelflow.source_registry import observed_source, register_source
from sentinelflow.web import Database, require_local_post

router = APIRouter(prefix="/api/v1/intake")


class Submission(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: UUID
    module: Annotated[str, StringConstraints(min_length=1, max_length=32)]
    case_name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
    source_id: UUID | None = None

    @field_validator("case_name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        if not value.isprintable():
            raise ValueError("Use a printable case name")
        return value


@dataclass(frozen=True)
class IntakeModule:
    label: str
    new_source_label: str
    source_hint: str
    sources: Callable[[Session, UUID | None], list[dict]]
    investigate: Callable[[Session, Submission], UUID]


def _psl_sources(session: Session, selected: UUID | None) -> list[dict]:
    ready = select(Campaign).where(Campaign.terminal_replay.is_not(None))
    campaigns = list(session.scalars(ready.order_by(Campaign.created_at.desc(), Campaign.id).limit(30)))
    if selected is not None and all(item.id != selected for item in campaigns):
        campaign = session.scalar(ready.where(Campaign.id == selected))
        if campaign is not None:
            campaigns.append(campaign)
    return [
        {"id": str(campaign.id), "label": "已回放演练", "created_at": timestamp(campaign.created_at)}
        for campaign in campaigns
    ]


def _psl_investigate(session: Session, submission: Submission) -> UUID:
    if submission.source_id is None:
        campaign = lab.create_campaign(session)
        lab.replay(session, campaign)
    else:
        campaign = session.get(Campaign, submission.source_id, with_for_update={"read": True})
        if campaign is None or not campaign.terminal_replay:
            raise HTTPException(404, "exercise_not_ready")

    events = lab.events_for(session, campaign.id)
    terminal = campaign.terminal_replay
    access = next((event for event in events if event["event_type"] == "link.accessed"), None)
    if access is None or not terminal:
        raise HTTPException(409, "exercise_evidence_incomplete")

    # Import into an isolated scope even if these exercise bytes were previously imported via CLI.
    # Match ingestion's lock order before registering sources.
    scope = f"psl-intake-{submission.request_id}"
    session.execute(text("LOCK TABLE canonical_events IN SHARE ROW EXCLUSIVE MODE"))
    batches = []
    bindings = {}
    for connector, records in (("psl", events), ("wazuh", terminal)):
        producer, instance = observed_source(connector, CONNECTORS[connector](records[0]), records[0])
        binding = register_source(
            session, connector, scope, producer, instance, tenant="sentinelflow-synthetic-lab",
            actor="psl-case-intake", reason="Local synthetic exercise evidence",
        )
        bindings[connector] = binding
        imported = stage_import(
            session, connector, map(json_line, records), f"{connector}-{campaign.id}.jsonl",
            instance_id=UUID(binding["instance_id"]), scope=scope,
        )
        if imported["accepted"] != len(records):
            raise HTTPException(409, "exercise_evidence_incomplete")
        batches.append(UUID(imported["batch_id"]))

    scenario = json.loads((REFERENCE_CASE / "scenario.json").read_bytes())
    scenario["case_id"] = submission.case_name
    scenario["assignment"] = {
        "recipient_id": access["recipient"]["recipient_id"],
        "wazuh_source_id": bindings["wazuh"]["producer_id"],
        "source_instance_id": bindings["wazuh"]["instance_id"],
        "agent_id": terminal[0]["agent"]["id"],
    }
    scenario["message_link"].update(
        message_id=access["message"]["message_id"],
        tracking_token_id=access["interaction"]["tracking_token_id"],
    )
    graph = build_graph(session, batches, parse_scenario(json_line(scenario), "psl-exercise.json"))
    snapshot_id = UUID(graph["snapshot_id"])
    run_investigation(session, snapshot_id)
    return snapshot_id


MODULES = {
    "psl": IntakeModule(
        label="钓鱼邮件演练（PSL）",
        new_source_label="生成新的演练数据",
        source_hint="使用本地模拟邮件与合成终端事件开展调查。",
        sources=_psl_sources,
        investigate=_psl_investigate,
    ),
}


def _require_intake(request: Request) -> None:
    if request.app.state.investigation_security.accounts is not None:
        raise HTTPException(403, "intake_read_only")


def _module(module: str) -> IntakeModule:
    if module not in MODULES:
        raise HTTPException(404, "module_unavailable")
    return MODULES[module]


@router.get("/modules")
def list_modules(request: Request, response: Response) -> dict:
    response.headers.update(RESPONSE_HEADERS)
    read_only = request.app.state.investigation_security.accounts is not None
    return {"mode": "controlled" if read_only else "local", "modules": [
        {"id": key, "label": module.label, "new_source_label": module.new_source_label,
         "source_hint": module.source_hint}
        for key, module in MODULES.items() if not read_only
    ]}


@router.get("/modules/{module}/sources", dependencies=[Depends(_require_intake)])
def list_sources(module: str, session: Database, response: Response, selected: UUID | None = None) -> dict:
    response.headers.update(RESPONSE_HEADERS)
    return {"items": _module(module).sources(session, selected)}


@router.post("/submissions", dependencies=[Depends(_require_intake), Depends(require_local_post)])
def submit_case(submission: Submission, session: Database, response: Response) -> dict:
    response.headers.update(RESPONSE_HEADERS)
    module = _module(submission.module)
    try:
        session.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                        {"key": f"sentinelflow:intake:{submission.request_id}"})
        receipt = session.get(CaseSubmission, submission.request_id)
        if receipt is None:
            snapshot_id = module.investigate(session, submission)
            receipt = CaseSubmission(
                id=submission.request_id, module=submission.module, case_name=submission.case_name,
                source_id=submission.source_id, snapshot_id=snapshot_id,
            )
            session.add(receipt)
            session.flush()
            response.status_code = 201
        elif (receipt.module, receipt.case_name, receipt.source_id) != (
            submission.module, submission.case_name, submission.source_id,
        ):
            raise HTTPException(409, "submission_conflict")
    except (ContractError, EvidenceIntegrityError) as error:
        raise HTTPException(409, "exercise_evidence_incomplete") from error
    except SQLAlchemyError as error:
        raise HTTPException(503, "intake_storage_unavailable") from error
    return {"snapshot_id": str(receipt.snapshot_id)}
