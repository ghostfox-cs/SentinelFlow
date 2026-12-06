import json
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError

from sentinelflow.database import make_engine, make_session_factory
from sentinelflow.evidence import (
    change_evidence, evidence_manifest, export_evidence_ref, inspect_evidence, lifecycle_audit, verify_evidence,
)
from sentinelflow.graph import build_graph
from sentinelflow.main import create_app
from sentinelflow.ingestion import stage_import
from sentinelflow.models import CanonicalEvent, EvidenceRecord, SourceImportBatch, SourceImportRow

SAMPLE = Path("fixtures/contracts/cases/awareness-001/wazuh.jsonl")


@pytest.fixture
def sessions(postgres_url):
    engine = make_engine(postgres_url)
    try:
        yield make_session_factory(engine)
    finally:
        engine.dispose()


def _stage(session):
    first = json.loads(SAMPLE.read_bytes().splitlines()[0])
    original = b"\xef\xbb\xbf" + json.dumps(first).encode()
    duplicate = json.dumps(first, sort_keys=True).encode()
    conflict = json.dumps({**first, "location": "another-observation"}).encode()
    report = stage_import(session, "wazuh", [original + b"\r\n", duplicate + b"\n", conflict], "case.jsonl")
    return UUID(report["batch_id"]), [original, duplicate, conflict]


def _action(session, ref, action):
    return change_evidence(session, ref, action, actor="reviewer", reason="lifecycle acceptance")


def test_conflict_catalog_retains_first_observation_and_detects_independent_tampering(sessions):
    with sessions.begin() as session:
        batch, raw = _stage(session)
        catalog = evidence_manifest(session, batch)["catalog"]
        assert [entry["disposition"] for entry in catalog] == ["accepted", "duplicate", "conflict"]
        assert catalog[2]["conflicts_with_ref"] == catalog[0]["evidence_ref"]
        assert session.scalar(select(func.count()).select_from(CanonicalEvent)) == 1
        for entry, expected in zip(catalog, raw, strict=True):
            details, actual = inspect_evidence(session, entry["evidence_ref"])
            assert (details["integrity"], actual) == ("verified", expected)
        session.get(SourceImportRow, (batch, 1)).raw_bytes = b"tampered"
        session.flush()
        assert inspect_evidence(session, f"{batch}:1")[0]["reason"] == "byte_digest_mismatch"
        record = session.get(EvidenceRecord, f"{batch}:3")
        record.manifest = {**record.manifest, "disposition": "duplicate"}
        session.flush()
        assert inspect_evidence(session, record.evidence_ref)[0]["reason"] == "manifest_digest_mismatch"


def test_hold_and_audit_failure_protect_purge_and_duplicate_copies(sessions):
    with sessions.begin() as session:
        batch, raw = _stage(session)
        ref = f"{batch}:1"
        assert _action(session, ref, "restrict")["status"] == "applied"
        assert inspect_evidence(session, ref)[0]["reason"] == "restricted"
        _action(session, ref, "restore")
        _action(session, f"{batch}:2", "hold")
        assert _action(session, ref, "purge")["status"] == "denied"
        _action(session, f"{batch}:2", "release")
    with pytest.raises(DBAPIError):
        with sessions.begin() as session:
            session.execute(text("ALTER TABLE evidence_audit ADD CHECK (action <> 'purge')"))
            _action(session, ref, "purge")
    with sessions.begin() as session:
        assert inspect_evidence(session, ref)[1] == raw[0]
        assert _action(session, ref, "purge")["affected"] == 2
        for line in (1, 2):
            row = session.get(SourceImportRow, (batch, line))
            assert row.raw_bytes is None and row.payload is None
            assert inspect_evidence(session, f"{batch}:{line}")[0]["reason"] == "purged"
        assert inspect_evidence(session, f"{batch}:3")[1] == raw[2]
        assert lifecycle_audit(session, ref)["records"][-1]["action"] == "purge"
        repeated = stage_import(session, "wazuh", [raw[1]], "repeat.jsonl")
        assert inspect_evidence(session, f"{repeated['batch_id']}:1")[0]["reason"] == "purged"

def test_rejected_rows_have_byte_exact_evidence_without_a_canonical_event(sessions):
    inputs = (b"\xef\xbb\xbf{broken\r\n", b"\xff\n", b"\n", b"{}")
    expected = (b"\xef\xbb\xbf{broken", b"\xff", b"", b"{}")
    with sessions.begin() as session:
        report = stage_import(session, "wazuh", inputs, "rejected.jsonl")
        batch_id = UUID(report["batch_id"])
        manifest = evidence_manifest(session, batch_id)
        assert report["rejected"] == 4 and manifest["canonical_events"] == 0
        assert len(manifest["catalog"]) == 4
        for line, (item, raw) in enumerate(zip(manifest["catalog"], expected, strict=True), start=1):
            assert item["evidence_ref"] == f"{batch_id}:{line}"
            assert item["event_id"] is None and item["disposition"] == "rejected"
            assert item["rejection"]["error_code"] == report["records"][line - 1]["error_code"]
            assert item["byte_sha256"] == sha256(raw).hexdigest()
            assert export_evidence_ref(session, item["evidence_ref"]) == raw

        checked = verify_evidence(session, batch_id, inputs)
        assert checked["status"] == "passed"
        assert all(item["file"]["status"] == "verified" for item in checked["catalog"])
        assert verify_evidence(session, batch_id, [b"altered", *inputs[1:]])["status"] == "failed"

        ref = f"{batch_id}:2"
        assert _action(session, ref, "purge")["status"] == "applied"
        details, raw = inspect_evidence(session, ref)
        assert (details["reason"], raw) == ("purged", None)


@pytest.mark.parametrize("postgres_url", ["0010"], indirect=True)
def test_upgrade_catalogs_historical_rejections_without_inventing_bytes(sessions, postgres_url, monkeypatch):
    batch = uuid4()
    with sessions.begin() as session:
        session.add(SourceImportBatch(id=batch, connector="wazuh", input_name="legacy.jsonl",
                                      imported_at=datetime.now(UTC)))
        session.flush()
        session.add(SourceImportRow(batch_id=batch, line_number=1, status="rejected",
                                    error_code="invalid_json", reason="Historical malformed input"))
    monkeypatch.setenv("SENTINELFLOW_DATABASE_URL", postgres_url.render_as_string(hide_password=False))
    command.upgrade(Config("alembic.ini"), "head")
    with sessions.begin() as session:
        entries = evidence_manifest(session, batch)["catalog"]
        assert [entry["disposition"] for entry in entries] == ["rejected"]
        ref = entries[0]["evidence_ref"]
        details, raw = inspect_evidence(session, ref)
        assert details["digest_origin"] == "unavailable"
        assert details["reason"] == "legacy_unavailable"
        assert details["byte_sha256"] is None and details["size_bytes"] is None and raw is None
        assert details["rejection"]["error_code"] == "invalid_json"


def test_rejected_bytes_stay_outside_investigation_api(sessions, postgres_url):
    with sessions.begin() as session:
        good = SAMPLE.read_bytes().splitlines(keepends=True)[0]
        report = stage_import(session, "wazuh", [good, b"bad input"], "mixed.jsonl")
        batch = UUID(report["batch_id"])
        snapshot = build_graph(session, [batch])
        snapshot_id = snapshot["snapshot_id"]
        ref = f"{batch}:2"
        assert export_evidence_ref(session, ref) == b"bad input"

    url = postgres_url.render_as_string(hide_password=False)
    with TestClient(create_app(url), base_url="http://localhost") as client:
        base = f"/api/v1/cases/{snapshot_id}"
        assert client.get(f"{base}/evidence/{ref}").status_code == 404
        assert client.get(f"{base}/evidence/{ref}/raw").status_code == 404
        manifest = client.get(f"{base}/graph").json()["input_manifest"]
        assert [item["evidence_ref"] for item in manifest["evidence_index"]] == [f"{batch}:1"]
