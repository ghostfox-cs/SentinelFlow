"""Editable synthetic mail exercises backed by the existing campaign/event store."""
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator
from sqlalchemy import select

from sentinelflow import lab
from sentinelflow.models import Campaign
from sentinelflow.serialization import timestamp
from sentinelflow.web import Database, require_local_post
from sentinelflow.custom_mail_investigation import investigate_message

Subject = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
Body = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
Recipient = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=50)]

class Composition(BaseModel):
    model_config = ConfigDict(extra='forbid')
    subject: Subject
    body: Body
    recipients: list[Recipient] = Field(min_length=1, max_length=20)

    @field_validator('subject','body')
    @classmethod
    def safe_text(cls,value):
        if '\x00' in value:
            raise ValueError('Text contains a null character')
        return value

    @field_validator('recipients')
    @classmethod
    def distinct(cls,value):
        if len(set(value)) != len(value) or any(any(ord(c)<32 for c in name) for name in value):
            raise ValueError('Recipients must be unique names without control characters')
        return value

def campaign_for(session, campaign_id, *, lock=False):
    campaign=session.get(Campaign,campaign_id,with_for_update={'read':not lock})
    if campaign is None or not campaign.composition:
        raise HTTPException(404,'演练不存在。')
    return campaign

def summary(campaign):
    return {'id':str(campaign.id),'created_at':timestamp(campaign.created_at),
            'subject':campaign.composition['subject'],'recipient_count':len(campaign.composition['recipients'])}

def install_mail_lab(app, render_page):
    router = APIRouter()

    @router.get('/mail-lab')
    def page():
        body = (Path(__file__).parent / 'templates/mail_lab.html').read_text(encoding='utf-8')
        response = render_page('邮件演练', body)
        response.headers['Content-Security-Policy'] += "; script-src 'self'; connect-src 'self'"
        return response

    @router.get('/api/v1/lab/campaigns')
    def campaigns(session: Database, offset: int = 0):
        if offset<0 or offset>100000:
            raise HTTPException(422,'Invalid offset')
        rows=list(session.scalars(select(Campaign).where(Campaign.composition.is_not(None)).order_by(Campaign.created_at.desc(),Campaign.id).offset(offset).limit(31)))
        return {'items':[summary(row) for row in rows[:30]],'next_offset':offset+30 if len(rows)>30 else None}

    @router.post('/api/v1/lab/campaigns',status_code=201,dependencies=[Depends(require_local_post)])
    def create(body: Composition, session: Database):
        composition={'subject':body.subject,'body':body.body,
                     'recipients':[{'id':f'participant-{i:03d}','name':name} for i,name in enumerate(body.recipients,1)]}
        campaign=lab.create_campaign(session,composition=composition)
        lab.start_campaign(session,campaign)
        return summary(campaign)

    @router.get('/api/v1/lab/campaigns/{campaign_id}')
    def details(campaign_id: UUID, session: Database):
        campaign=campaign_for(session,campaign_id)
        events=lab.events_for(session,campaign.id)
        return {**summary(campaign),'composition':campaign.composition,'events':events,'statistics':lab.statistics(events,campaign)}

    @router.post('/api/v1/lab/campaigns/{campaign_id}/recipients/{recipient}/investigation',dependencies=[Depends(require_local_post)])
    def investigate(campaign_id: UUID, recipient: str, session: Database):
        campaign=campaign_for(session,campaign_id)
        if recipient not in {r['id'] for r in campaign.composition['recipients']}:
            raise HTTPException(404,'收件人不属于本次演练。')
        snapshot_id,created=investigate_message(session,campaign,recipient)
        return {'snapshot_id':str(snapshot_id),'created':created,'url':f'/analyst?snapshot={snapshot_id}'}

    @router.post('/api/v1/lab/campaigns/{campaign_id}/recipients/{recipient}/{action}',dependencies=[Depends(require_local_post)])
    def act(campaign_id: UUID, recipient: str, action: Literal['view','report'], session: Database):
        campaign=campaign_for(session,campaign_id,lock=True)
        if recipient not in {r['id'] for r in campaign.composition['recipients']}:
            raise HTTPException(404,'收件人不属于本次演练。')
        lab.record_action(session,campaign,action,recipient=recipient)
        return {'statistics':lab.statistics(lab.events_for(session,campaign.id),campaign)}

    app.include_router(router)
