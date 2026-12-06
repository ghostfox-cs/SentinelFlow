from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError

from sentinelflow.contracts import ROOT
from sentinelflow.database import make_engine, make_session_factory
from sentinelflow.evidence import EvidenceIntegrityError, change_evidence, verify_evidence
from sentinelflow.graph import build_graph, export_snapshot, graph_snapshot
from sentinelflow.ingestion import export_canonical, stage_import
from sentinelflow.investigation import CASES_PATH
from sentinelflow.main import create_app
from sentinelflow.models import CanonicalEvent, GraphSnapshot, SnapshotTimeline
from sentinelflow.packages import export_investigation_package
from sentinelflow.reasoner import run_investigation
from sentinelflow.snapshots import SnapshotIntegrityError, snapshot_digest

FIXTURE = Path("fixtures/contracts/cases/awareness-001")


def test_snapshot_digest_encoding():
    assert snapshot_digest({"text": "证据", "missing": None}, [], []) == "ea3cf8688e6f8818693a6393040152728f56a51b4fb1ad81aa4dad8a1a6b66e1"


def test_concurrent_publish_and_reproduce_after_source_changes(postgres_url):
    engine = make_engine(postgres_url)
    sessions = make_session_factory(engine)
    try:
        with sessions.begin() as session:
            batch = UUID(stage_import(session, "psl", (FIXTURE / "psl.jsonl").read_bytes().splitlines(),
                                      "psl.jsonl")["batch_id"])

        def build(_):
            with sessions.begin() as session:
                return build_graph(session, [batch])

        with ThreadPoolExecutor(2) as pool:
            left, right = pool.map(build, range(2))
        assert left == right
        snapshot_id = UUID(left["snapshot_id"])
        with sessions.begin() as session:
            assert session.scalar(select(func.count()).select_from(GraphSnapshot)) == 1
            frozen = export_snapshot(session, snapshot_id)
            session.execute(text("SET LOCAL session_replication_role = replica"))
            event = session.get(CanonicalEvent, UUID(frozen["timeline"][0]["event_id"]))
            event.payload = {**event.payload, "event_type": "edited.after.build"}
            new = build_graph(session, [batch], supersedes_snapshot_id=snapshot_id)
            assert new["supersedes_snapshot_id"] == left["snapshot_id"]
            assert new["snapshot_id"] != left["snapshot_id"]
            ref = frozen["timeline"][0]["evidence_ref"]
            change_evidence(session, ref, "purge", actor="reviewer", reason="test retirement")
            assert export_snapshot(session, snapshot_id) == frozen

        with TestClient(create_app(postgres_url), base_url="http://localhost") as client:
            endpoint = f"{CASES_PATH}/{snapshot_id}"
            response = client.get(f"{endpoint}/evidence/{ref}")
            assert response.json()["at_build"]["integrity_at_build"] == "verified"
            assert response.json()["catalog"]["availability"] == "purged"
            assert client.get(f"{endpoint}/evidence/{ref}/raw").status_code == 409

        with pytest.raises(DBAPIError, match="immutable"):
            with sessions.begin() as session:
                session.execute(update(SnapshotTimeline).where(
                    SnapshotTimeline.snapshot_id == snapshot_id, SnapshotTimeline.position == 0,
                ).values(details={}))
        with sessions.begin() as session:
            session.execute(text("SET LOCAL session_replication_role = replica"))
            session.execute(update(SnapshotTimeline).where(
                SnapshotTimeline.snapshot_id == snapshot_id, SnapshotTimeline.position == 0,
            ).values(details={}))
            with pytest.raises(SnapshotIntegrityError, match="snapshot_digest_mismatch"):
                export_snapshot(session, snapshot_id)
        with TestClient(create_app(postgres_url), base_url="http://localhost") as client:
            assert client.get(f"{CASES_PATH}/{snapshot_id}/timeline").status_code == 409
    finally:
        engine.dispose()


@pytest.mark.parametrize("postgres_url", ["0006"], indirect=True)
def test_0006_snapshot_id_remains_readable_as_legacy(postgres_url, monkeypatch):
    monkeypatch.setenv("SENTINELFLOW_DATABASE_URL", postgres_url.render_as_string(hide_password=False))
    engine = make_engine(postgres_url)
    snapshot_id, batch = uuid4(), uuid4()
    try:
        with engine.begin() as connection:
            connection.execute(text("""
                INSERT INTO source_import_batches VALUES (:batch, 'psl', 'legacy.jsonl', now())
            """), {"batch": batch})
            connection.execute(text("""
                INSERT INTO graph_snapshots (id, created_at, details) VALUES
                    (:snapshot, now(), jsonb_build_object('case_id', NULL, 'graph_version', '1.0.0',
                     'batch_ids', jsonb_build_array(CAST(:batch AS text)), 'gaps', '[]'::jsonb, 'scenario', NULL))
            """), {"snapshot": snapshot_id, "batch": batch})
        command.upgrade(Config(str(ROOT / "alembic.ini")), "head")
        with make_session_factory(engine).begin() as session:
            legacy = graph_snapshot(session, snapshot_id)
            assert legacy["snapshot_id"] == str(snapshot_id)
            assert legacy["snapshot_status"] == "legacy_partial"
            assert legacy["snapshot_sha256"] is None
            with pytest.raises(SnapshotIntegrityError, match="frozen_snapshot_required"):
                run_investigation(session, snapshot_id)
            with pytest.raises(SnapshotIntegrityError, match="frozen_snapshot_required"):
                export_investigation_package(session, snapshot_id)
            new = build_graph(session, [batch], supersedes_snapshot_id=snapshot_id)
            assert new["snapshot_status"] == "frozen"
            assert new["supersedes_snapshot_id"] == str(snapshot_id)
        with TestClient(create_app(postgres_url), base_url="http://localhost") as client:
            assert client.get(f"{CASES_PATH}/{snapshot_id}/graph").status_code == 200
            for resource in ("hypotheses", "claims", "sufficiency", "package"):
                assert client.get(f"{CASES_PATH}/{snapshot_id}/{resource}").status_code == 409
    finally:
        engine.dispose()

def test_canonical_integrity_blocks_changes_and_preserves_frozen_content(postgres_url):
    engine = make_engine(postgres_url)
    sessions = make_session_factory(engine)
    try:
        with sessions.begin() as session:
            first = (FIXTURE / "wazuh.jsonl").read_bytes().splitlines()[0]
            batch = UUID(stage_import(session, "wazuh", [first], "digest.jsonl")["batch_id"])
            original = build_graph(session, [batch])
            snapshot_id = UUID(original["snapshot_id"])
            frozen = export_snapshot(session, snapshot_id)
            event_id = UUID(frozen["timeline"][0]["event_id"])
            integrity = verify_evidence(session, batch)["records"][0]["canonical_integrity"]
            assert integrity["status"] == "verified" and integrity["digest_origin"] == "at_ingest"
            assert original["input_manifest"]["canonical_event_digests"][str(event_id)] == integrity["expected_sha256"]

        for statement in (
            update(CanonicalEvent).where(CanonicalEvent.id == event_id).values(payload={}),
            text("DELETE FROM canonical_events"),
            text("TRUNCATE canonical_events CASCADE"),
        ):
            with pytest.raises(DBAPIError, match="canonical event is immutable"):
                with sessions.begin() as session:
                    session.execute(statement)

        with sessions.begin() as session:
            session.execute(text("SET LOCAL session_replication_role = replica"))
            event = session.get(CanonicalEvent, event_id)
            event.payload = {**event.payload, "event_type": "changed.after.import"}
            session.flush()
            report = verify_evidence(session, batch)
            assert report["status"] == "failed"
            record = report["records"][0]
            assert record["stored"]["status"] == "verified"
            assert record["canonical_integrity"]["status"] == "mismatch"
            with pytest.raises(EvidenceIntegrityError, match="canonical_payload_digest_mismatch"):
                export_canonical(session, batch)

            new = build_graph(session, [batch], supersedes_snapshot_id=snapshot_id)
            assert not new["edges"] and not new["input_manifest"]["selected_event_ids"]
            assert {"reason": "canonical_payload_digest_mismatch", "event_ids": [str(event_id)]} in new["gaps"]
            assert export_snapshot(session, snapshot_id) == frozen
    finally:
        engine.dispose()
