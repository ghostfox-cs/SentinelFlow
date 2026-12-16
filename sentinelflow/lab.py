"""Local awareness exercises using a fixed synthetic inbox message."""

from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4, uuid5

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from sentinelflow.contracts import validate_event
from sentinelflow.models import Campaign, LabEvent
from sentinelflow.replay import terminal_events
from sentinelflow.serialization import timestamp

SCENARIO = "awareness-001"
PARTICIPANT = "participant-001"
SUBJECT = "[演练] 测试收件箱中的陌生消息"
BODY = "这是一封虚构的培训消息。练习核对发件人和请求内容，然后使用收件箱的举报功能。"


class CampaignNotStarted(ValueError):
    pass


def _emit(
    session: Session,
    campaign: Campaign,
    event_type: str,
    occurred_at: datetime,
    recipient: str = PARTICIPANT,
    **fields,
) -> None:
    event_key = f'{event_type}:{recipient}' if campaign.composition and not event_type.startswith('campaign.') else event_type
    event_id = uuid5(campaign.id, event_key)
    event = {
        "schema_version": "1.0.0",
        "event_id": str(event_id),
        "event_type": event_type,
        "occurred_at": timestamp(occurred_at),
        "emitted_at": timestamp(max(occurred_at, datetime.now(UTC))),
        "source": {
            "source_id": "src-psl-local",
            "source_type": "phishing_simulation_lab",
            "source_instance_id": SCENARIO,
        },
        "campaign": {
            "campaign_id": str(campaign.id),
            "campaign_type": "awareness_simulation",
            "scenario_id": SCENARIO,
            "environment": "authorized_test_sink",
        },
        **fields,
    }
    if not event_type.startswith("campaign."):
        event["recipient"] = {
            "recipient_id": recipient,
            "recipient_classification": "synthetic",
        }
        event["message"] = {
            "message_id": str(uuid5(campaign.id, f"inbox:{recipient}")),
            "template_id": "awareness-template-001",
        }
    validate_event("phishing", event)
    session.execute(
        insert(LabEvent)
        .values(id=event_id, campaign_id=campaign.id, occurred_at=occurred_at, payload=event)
        .on_conflict_do_nothing(index_elements=[LabEvent.id])
    )


def create_campaign(session: Session, *, composition: dict | None = None) -> Campaign:
    campaign = Campaign(id=uuid4(), created_at=datetime.now(UTC), composition=composition)
    session.add(campaign)
    session.flush()
    _emit(session, campaign, "campaign.created", campaign.created_at)
    return campaign


def start_campaign(session: Session, campaign: Campaign) -> datetime:
    """Start the campaign while its row is locked by the request."""
    if campaign.started_at is not None:
        return campaign.started_at
    campaign.started_at = max(campaign.created_at, datetime.now(UTC))
    _emit(session, campaign, "campaign.started", campaign.started_at)
    recipients = campaign.composition['recipients'] if campaign.composition else [{'id': PARTICIPANT}]
    for recipient in recipients:
        _emit(
            session, campaign, "email.submitted", campaign.started_at, recipient=recipient['id'],
            delivery={"sink_id": "offline-inbox", "smtp_status": "pending"},
        )
    return campaign.started_at


def record_action(
    session: Session,
    campaign: Campaign,
    action: Literal["view", "report"],
    *,
    occurred_at: datetime | None = None,
    recipient: str = PARTICIPANT,
) -> None:
    assigned = [r['id'] for r in campaign.composition['recipients']] if campaign.composition else [PARTICIPANT]
    if recipient not in assigned:
        raise ValueError('Recipient is not assigned to this campaign')
    if campaign.started_at is None:
        raise CampaignNotStarted("Start the campaign before using the inbox")
    occurred_at = occurred_at or max(campaign.started_at, datetime.now(UTC))
    if action == "view":
        _emit(
            session, campaign, "link.accessed", occurred_at, recipient=recipient,
            interaction={
                "tracking_token_id": str(uuid5(campaign.id, f"offline-view:{recipient}" if campaign.composition else "offline-view")),
                "access_classification": "unknown",
                "classification_method": "not_assessed",
            },
        )
    else:
        _emit(
            session, campaign, "recipient.reported", occurred_at, recipient=recipient,
            report={"report_channel": "training_portal"},
        )


def replay(session: Session, campaign: Campaign) -> None:
    """Fill the reference actions and save one terminal replay per campaign."""
    if campaign.composition:
        raise ValueError('Custom messages do not have reference terminal evidence')
    if campaign.terminal_replay is not None:
        return
    start = start_campaign(session, campaign)
    record_action(session, campaign, "view", occurred_at=start + timedelta(seconds=12))
    record_action(session, campaign, "report", occurred_at=start + timedelta(seconds=30))
    campaign.terminal_replay = terminal_events(campaign.id, start)


def events_for(session: Session, campaign_id: UUID) -> list[dict]:
    return list(session.scalars(
        select(LabEvent.payload)
        .where(LabEvent.campaign_id == campaign_id)
        .order_by(LabEvent.occurred_at, LabEvent.payload["event_type"].astext, LabEvent.id)
    ))


def statistics(events: list[dict], campaign: Campaign) -> dict[str, int]:
    counts = Counter(event["event_type"] for event in events)
    return {
        "submitted": counts["email.submitted"],
        "training_views": counts["link.accessed"],
        "reports": counts["recipient.reported"],
        "terminal_events": len(campaign.terminal_replay or []),
    }
