import os
from contextlib import asynccontextmanager
from html import escape
from pathlib import Path
from string import Template
from typing import Literal
from uuid import UUID

from alembic.config import Config
from alembic.script import ScriptDirectory
from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.staticfiles import StaticFiles

from sentinelflow import __version__, lab
from sentinelflow.lab_tracking import render_tracking
from sentinelflow.mail_lab import install_mail_lab
from sentinelflow.contracts import ROOT
from sentinelflow.database import database_url, make_engine, make_session_factory
from sentinelflow.intake import router as intake_router
from sentinelflow.investigation import router as investigation_router
from sentinelflow.investigation_security import InvestigationSecurity, configured_accounts
from sentinelflow.models import (
    Campaign, CanonicalEvent, CaseSubmission, EvidenceAudit, EvidenceRecord, EvidenceVerification, GraphSnapshot, LabEvent,
    InvestigationAudit, RegisteredSourceInstance, ReviewDecision, ReviewSubmission, SnapshotTimeline, SourceImportBatch, SourceImportRow,
)
from sentinelflow.reviews import router as reviews_router
from sentinelflow.serialization import json_line
from sentinelflow.web import Database, require_local_post

PAGE = Template((Path(__file__).parent / "templates/lab.html").read_text(encoding="utf-8"))


def page(title: str, body: str) -> HTMLResponse:
    return HTMLResponse(
        PAGE.substitute(title=escape(title), body=body),
        headers={
            "Content-Security-Policy": (
                "default-src 'none'; style-src 'unsafe-inline'; "
                "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
            ),
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


def post_button(path: str, label: str) -> str:
    return f'<form action="{escape(path)}" method="post"><button>{escape(label)}</button></form>'


def _campaign(session: Session, campaign_id: UUID, *, lock: bool = False) -> Campaign:
    # A shared lock keeps statistics consistent with the activity snapshot.
    campaign = session.get(Campaign, campaign_id, with_for_update={"read": not lock})
    if campaign is None:
        raise HTTPException(404, "Campaign not found")
    return campaign


def jsonl_attachment(name: str, events: list[dict]) -> Response:
    return Response(
        b"".join(map(json_line, events)),
        media_type="application/x-ndjson",
        headers={
            "Content-Disposition": f'attachment; filename="{name}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


def create_app(url: str | None = None) -> FastAPI:
    expected_heads = set(ScriptDirectory.from_config(Config(str(ROOT / "alembic.ini"))).get_heads())
    accounts = configured_accounts()
    custom_mail = accounts is None and os.environ.get("SENTINELFLOW_LOCAL_MAIL_LAB") == "1"
    engine = make_engine(url or database_url())
    review_url = os.environ.get("SENTINELFLOW_REVIEW_DATABASE_URL") if accounts is not None else None
    review_engine = make_engine(review_url) if review_url else None

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            engine.dispose()
            if review_engine is not None:
                review_engine.dispose()

    app = FastAPI(
        title="SentinelFlow", version=__version__, lifespan=lifespan,
        docs_url=None, redoc_url=None,
    )
    app.state.sessions = make_session_factory(engine)
    app.state.review_sessions = make_session_factory(review_engine) if review_engine is not None else None
    security = InvestigationSecurity(accounts, app.state.sessions)
    app.state.investigation_security = security
    app.middleware("http")(security.middleware)
    allowed_hosts = ["localhost", "127.0.0.1"]
    if accounts is not None:
        allowed_hosts.extend(host.strip() for host in os.environ.get("SENTINELFLOW_TRUSTED_HOSTS", "").split(",")
                             if host.strip() and "*" not in host)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts)
    app.include_router(investigation_router)
    app.include_router(intake_router)
    app.include_router(reviews_router)

    app.mount("/analyst/assets", StaticFiles(directory=Path(__file__).parent / "analyst_assets"), name="analyst-assets")

    @app.get("/analyst", response_class=HTMLResponse)
    def analyst_console():
        html = (Path(__file__).parent / "templates/analyst.html").read_text(encoding="utf-8")
        return HTMLResponse(html, headers={
            "Content-Security-Policy": (
                "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                "form-action 'none'; frame-ancestors 'none'; base-uri 'none'"
            ),
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
        })

    @app.get("/health")
    def health():
        return {"status": "ok", "version": __version__}

    @app.get("/ready")
    def ready():
        try:
            with engine.connect() as connection:
                heads = set(connection.scalars(text("SELECT version_num FROM alembic_version")))
                if heads != expected_heads:
                    return JSONResponse({"status": "unavailable"}, status_code=503)
                connection.execute(select(Campaign.terminal_replay).limit(0))
                connection.execute(select(LabEvent.id).limit(0))
                connection.execute(select(SourceImportBatch.id).limit(0))
                connection.execute(select(SourceImportRow.canonical_event_id).limit(0))
                connection.execute(select(
                    CanonicalEvent.canonical_payload_sha256, CanonicalEvent.canonical_digest_origin,
                ).limit(0))
                connection.execute(select(EvidenceVerification.id).limit(0))
                connection.execute(select(GraphSnapshot.sealed).limit(0))
                connection.execute(select(SnapshotTimeline.snapshot_id).limit(0))
                connection.execute(select(EvidenceRecord.evidence_ref).limit(0))
                connection.execute(select(EvidenceAudit.id).limit(0))
                connection.execute(select(InvestigationAudit.request_id).limit(0))
                connection.execute(select(RegisteredSourceInstance.id).limit(0))
                connection.execute(select(ReviewSubmission.id).limit(0))
                connection.execute(select(ReviewDecision.submission_id).limit(0))
                if accounts is None:
                    connection.execute(select(CaseSubmission.id).limit(0))
                if review_engine is not None:
                    reader = connection.execute(text("""
                        SELECT current_user AS role, current_database() AS db, current_schema() AS namespace,
                               has_table_privilege('case_review_submissions', 'INSERT')
                               OR has_table_privilege('case_review_decisions', 'INSERT') AS can_write_reviews
                    """)).mappings().one()
                    if reader["can_write_reviews"]:
                        return JSONResponse({"status": "unavailable"}, status_code=503)
            if review_engine is not None:
                with review_engine.connect() as connection:
                    ready_to_write = connection.scalar(text("""
                        SELECT current_user <> :role
                            AND current_database() = :db AND current_schema() = :namespace
                            AND current_setting('transaction_read_only') = 'off'
                            AND has_table_privilege('case_review_submissions', 'SELECT')
                            AND has_table_privilege('case_review_submissions', 'INSERT')
                            AND has_table_privilege('case_review_decisions', 'SELECT')
                            AND has_table_privilege('case_review_decisions', 'INSERT')
                            AND has_table_privilege('evidence_audit', 'INSERT')
                            AND has_table_privilege('graph_snapshots', 'SELECT')
                            AND has_table_privilege('investigation_runs', 'SELECT')
                    """), {key: reader[key] for key in ("role", "db", "namespace")})
                    if not ready_to_write:
                        return JSONResponse({"status": "unavailable"}, status_code=503)
        except SQLAlchemyError:
            return JSONResponse({"status": "unavailable"}, status_code=503)
        return {"status": "ready"}

    @app.get("/", include_in_schema=False)
    def home():
        return RedirectResponse("/analyst", status_code=303)

    @app.get("/lab/console", include_in_schema=False)
    def lab_back_to_console(activity: UUID | None = None):
        target = f"/analyst?activity={activity}" if accounts is None and activity else "/analyst"
        return RedirectResponse(target, status_code=303)

    @app.get("/lab", response_class=HTMLResponse)
    def lab_home(session: Database):
        campaigns = session.scalars(select(Campaign).order_by(Campaign.created_at.desc()).limit(30))
        items = "".join(
            f'<li><a href="/lab/{campaign.id}">活动 {campaign.id}</a></li>'
            for campaign in campaigns
        )
        body = "<p>使用虚拟收件人练习识别和举报可疑邮件。</p>"
        if custom_mail:
            body += '<a class="download" href="/mail-lab">进入邮件演练</a>'
        body += post_button("/lab", "创建演练活动")
        body += f"<h2>最近的活动</h2><ul>{items}</ul>" if items else ""
        return page("本地安全意识演练", body)

    @app.post("/lab", status_code=303, dependencies=[Depends(require_local_post)])
    def create_campaign(session: Database):
        campaign = lab.create_campaign(session)
        return RedirectResponse(f"/lab/{campaign.id}", status_code=303)

    @app.get("/lab/{campaign_id}", response_class=HTMLResponse)
    def show_campaign(campaign_id: UUID, session: Database):
        campaign = _campaign(session, campaign_id)
        if campaign.composition and custom_mail:
            return RedirectResponse(f'/mail-lab?campaign={campaign.id}',303)
        path = f"/lab/{campaign.id}"
        events = lab.events_for(session, campaign_id)
        counts = lab.statistics(events, campaign)
        body = (
            "<dl>"
            f'<div><dt>模拟投递</dt><dd>{counts["submitted"]}</dd></div>'
            f'<div><dt>培训页查看</dt><dd>{counts["training_views"]}</dd></div>'
            f'<div><dt>举报</dt><dd>{counts["reports"]}</dd></div>'
            f'<div><dt>终端事件</dt><dd>{counts["terminal_events"]}</dd></div>'
            "</dl><div class='actions'>"
        )
        if campaign.started_at is None:
            body += post_button(f"{path}/start", "启动活动")
        body += post_button(f"{path}/replay", "回放演练")
        body += f'<a class="download" href="{path}/events.jsonl">导出 PSL JSONL</a>'
        if campaign.terminal_replay is not None:
            body += f'<a class="download" href="{path}/terminal.jsonl">导出合成终端 JSONL</a>'
            if accounts is None:
                body += f'<a class="download" href="/lab/console?activity={campaign.id}">使用此演练新建案件</a>'
        body += "</div>"
        if campaign.started_at is not None:
            participant = lab.PARTICIPANT
            report = "<p>已举报</p>" if counts["reports"] else post_button(
                f"{path}/inbox/{participant}/report", "举报消息"
            )
            body += (
                f"<h2>模拟收件箱</h2><article><h3>{escape(participant)}</h3>"
                f"<strong>{escape(lab.SUBJECT)}</strong><p>{escape(lab.BODY)}</p>"
                + '<div class="actions">'
                + post_button(f"{path}/inbox/{participant}/view", "查看培训提示")
                + report
                + "</div></article>"
            )
        body += render_tracking(events)
        return page("演练活动", body)

    @app.post(
        "/lab/{campaign_id}/{operation}", status_code=303,
        dependencies=[Depends(require_local_post)],
    )
    def run_campaign(campaign_id: UUID, operation: Literal["start", "replay"], session: Database):
        campaign = _campaign(session, campaign_id, lock=True)
        if operation == "start":
            lab.start_campaign(session, campaign)
        else:
            if campaign.composition:
                raise HTTPException(409, '自定义邮件请使用逐封邮件操作，不生成预设终端证据。')
            lab.replay(session, campaign)
        return RedirectResponse(f"/lab/{campaign_id}", status_code=303)

    @app.post(
        "/lab/{campaign_id}/inbox/{participant}/{action}",
        dependencies=[Depends(require_local_post)],
    )
    def inbox_action(
        campaign_id: UUID, participant: str, action: Literal["view", "report"], session: Database
    ):
        if participant != lab.PARTICIPANT:
            raise HTTPException(404, "Synthetic participant not found")
        try:
            lab.record_action(session, _campaign(session, campaign_id, lock=True), action)
        except lab.CampaignNotStarted as error:
            raise HTTPException(409, str(error)) from error
        if action == "view":
            return page(
                "培训提示",
                "<p>核对发件人的身份和消息背景。遇到可疑请求时，用收件箱的举报功能通知安全团队。</p>"
                f'<p><a href="/lab/{campaign_id}">返回模拟收件箱</a></p>',
            )
        return RedirectResponse(f"/lab/{campaign_id}", status_code=303)

    @app.get("/lab/{campaign_id}/events.jsonl")
    def export_events(campaign_id: UUID, session: Database):
        _campaign(session, campaign_id)
        return jsonl_attachment(f"psl-{campaign_id}.jsonl", lab.events_for(session, campaign_id))

    @app.get("/lab/{campaign_id}/terminal.jsonl")
    def export_terminal(campaign_id: UUID, session: Database):
        replayed = _campaign(session, campaign_id).terminal_replay
        if replayed is None:
            raise HTTPException(404, "Replay the campaign to export terminal events")
        return jsonl_attachment(f"terminal-{campaign_id}.jsonl", replayed)

    @app.get("/lab/{campaign_id}/summary.json")
    def campaign_summary(campaign_id: UUID, session: Database):
        campaign = _campaign(session, campaign_id)
        return lab.statistics(lab.events_for(session, campaign_id), campaign)

    if custom_mail:
        install_mail_lab(app, page)
    return app


app = create_app()
