"""Investigate one synthetic message using only its recorded mail evidence."""
from hashlib import sha256
from uuid import UUID, uuid5

from sqlalchemy import text

from sentinelflow import lab
from sentinelflow.entities import parse_scenario
from sentinelflow.graph import build_graph
from sentinelflow.ingestion import CONNECTORS, stage_import
from sentinelflow.models import CaseSubmission
from sentinelflow.reasoner import run_investigation
from sentinelflow.serialization import json_line
from sentinelflow.source_registry import observed_source, register_source


def investigate_message(session, campaign, recipient):
    assignment=next(r for r in campaign.composition['recipients'] if r['id']==recipient)
    records=[event for event in lab.events_for(session,campaign.id)
             if event.get('recipient',{}).get('recipient_id')==recipient]
    if not records:
        raise ValueError('This message has no recorded evidence')
    digest=sha256(b''.join(map(json_line,records))).hexdigest()
    request_id=uuid5(campaign.id,f'mail-investigation:{recipient}:{digest}')
    session.execute(text('SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))'),
                    {'key':f'sentinelflow:intake:{request_id}'})
    existing=session.get(CaseSubmission,request_id)
    if existing:
        return existing.snapshot_id,False
    # Mirror intake lock order; never create a terminal replay for custom mail.
    session.execute(text('LOCK TABLE canonical_events IN SHARE ROW EXCLUSIVE MODE'))
    scope=f'custom-mail-{request_id}'
    producer,instance=observed_source('psl',CONNECTORS['psl'](records[0]),records[0])
    binding=register_source(session,'psl',scope,producer,instance,
        tenant='sentinelflow-synthetic-lab',actor='custom-mail-intake',reason='Recorded events for one synthetic recipient')
    imported=stage_import(session,'psl',map(json_line,records),f'mail-{campaign.id}-{recipient}.jsonl',
        instance_id=UUID(binding['instance_id']),scope=scope)
    if imported['accepted']!=len(records):
        raise ValueError('Mail evidence import is incomplete')
    subject=''.join(c if c.isprintable() else ' ' for c in campaign.composition['subject'])
    case_name=f'{subject[:65]} / {assignment["name"][:30]} / 邮件演练'
    # The URL and token describe local simulation configuration, not observed network activity.
    scenario={'case_id':case_name,'origin':'local_simulation_configuration',
              'message_link':{'message_id':records[0]['message']['message_id'],
                  'tracking_token_id':str(uuid5(campaign.id,f'offline-view:{recipient}')),
                  'url':f'https://training.invalid/local/{campaign.id}/{recipient}'},
              'simulation_context':{'campaign_id':str(campaign.id),'recipient_id':recipient,
                  'subject':campaign.composition['subject'],'body':campaign.composition['body'],
                  'boundary':'Synthetic configuration only; no SMTP, confirmed human interaction or endpoint evidence is supplied.'}}
    graph=build_graph(session,[UUID(imported['batch_id'])],parse_scenario(json_line(scenario),'local-mail-configuration.json'))
    snapshot_id=UUID(graph['snapshot_id'])
    run_investigation(session,snapshot_id)
    session.add(CaseSubmission(id=request_id,module=f'custom_mail:{recipient}',case_name=case_name,
                              source_id=campaign.id,snapshot_id=snapshot_id))
    session.flush()
    return snapshot_id,True
