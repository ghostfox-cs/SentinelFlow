import json
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from sentinelflow.database import make_engine, make_session_factory
from sentinelflow.entities import read_scenario
from sentinelflow.graph import build_graph
from sentinelflow.ingestion import stage_import
from sentinelflow.investigation_security import CASES_PATH, secret_digest
from sentinelflow.main import create_app
from sentinelflow.models import EvidenceAudit, InvestigationAudit, SourceImportRow

FIXTURES = Path("fixtures/contracts/cases/awareness-001")


def test_controlled_mode_requires_verifiers(monkeypatch):
    monkeypatch.setenv("SENTINELFLOW_API_MODE", "controlled")
    monkeypatch.delenv("SENTINELFLOW_API_ACCOUNTS_FILE", raising=False)
    with pytest.raises(RuntimeError, match="requires a valid account verifier file"):
        create_app()


@pytest.fixture
def security_lab(postgres_url, monkeypatch, tmp_path):
    engine = make_engine(postgres_url)
    sessions = make_session_factory(engine)
    with sessions.begin() as session:
        graphs = {}
        batches = {}
        for connector in ("psl", "wazuh"):
            original = (FIXTURES / f"{connector}.jsonl").read_bytes().splitlines()
            batches[connector] = UUID(stage_import(session, connector, original, f"{connector}.jsonl")["batch_id"])
            scenario = read_scenario(FIXTURES / "scenario.json") if connector == "psl" else None
            graphs[connector] = build_graph(session, [batches[connector]], scenario)
    path = tmp_path / "accounts.json"
    salt = b"v" * 16
    tokens = {}
    accounts = {}
    for name, char, actions, allowed in (
        ("read", "R", ["investigation:read"], "psl"),
        ("download", "S", ["investigation:read", "evidence:raw"], "psl"),
        ("other", "T", ["investigation:read", "evidence:raw"], "wazuh"),
    ):
        secret = char * 44
        tokens[name] = {"Authorization": f"Bearer {name}.{secret}"}
        cases = [graphs[allowed]["case_id"]] if name == "read" else []
        snapshots = [] if cases else [graphs[allowed]["snapshot_id"]]
        accounts[name] = {"actions": actions, "case_ids": cases, "snapshot_ids": snapshots,
                          "all_cases": False, "verifiers": [{"salt": salt.hex(), "sha256": secret_digest(salt, secret)}]}
    path.write_text(json.dumps({"schema_version": "1.0.0", "accounts": accounts}))
    monkeypatch.setenv("SENTINELFLOW_API_MODE", "controlled")
    monkeypatch.setenv("SENTINELFLOW_API_ACCOUNTS_FILE", str(path))
    app = create_app(postgres_url)
    try:
        with TestClient(app, base_url="http://localhost") as client:
            yield client, app.state.investigation_security, sessions, graphs, batches, tokens
    finally:
        engine.dispose()


def test_auth_scope_nested_references_and_private_headers(security_lab):
    client, _, sessions, graphs, batches, tokens = security_lab
    snapshot, outside = graphs["psl"]["snapshot_id"], graphs["wazuh"]["snapshot_id"]
    path = f"{CASES_PATH}/{snapshot}/evidence/{batches['psl']}:1"
    missing = client.get(path)
    assert missing.status_code == 401 and missing.headers["WWW-Authenticate"] == "Bearer"
    assert client.get(path, headers={"Authorization": "Bearer bad.token"}).status_code == 401
    assert client.get(path, headers=tokens["read"]).status_code == 200
    assert client.get(f"{path}/raw", headers=tokens["read"]).status_code == 403
    downloaded = client.get(f"{path}/raw", headers=tokens["download"])
    assert downloaded.status_code == 200
    assert downloaded.content == (FIXTURES / "psl.jsonl").read_bytes().splitlines()[0]
    assert downloaded.headers["Content-Disposition"].startswith("attachment;")
    assert downloaded.headers["Cache-Control"] == "no-store"
    assert downloaded.headers["X-Content-Type-Options"] == "nosniff"
    request_id = UUID(downloaded.headers["X-Request-ID"])
    assert client.get("/analyst").status_code == 200
    assert client.get(f"{CASES_PATH}/{snapshot}/report").status_code == 401
    for suffix in ("", "/graph", "/timeline", "/analysis", "/report", f"/evidence/{batches['wazuh']}:1/raw"):
        blocked = client.get(f"{CASES_PATH}/{outside}{suffix}", headers=tokens["download"])
        assert blocked.status_code == 404 and blocked.headers["Cache-Control"] == "no-store"
    not_found = client.get(f"{CASES_PATH}/{uuid4()}", headers=tokens["read"])
    assert not_found.json() == {"detail": "Case snapshot not found"}
    wrong_ref = client.get(f"{CASES_PATH}/{snapshot}/evidence/{batches['wazuh']}:1", headers=tokens["read"])
    assert wrong_ref.status_code == 404
    assert client.get(f"{CASES_PATH}/{snapshot}/timeline?limit=0", headers=tokens["read"]).status_code == 422
    listing = client.get(f"{CASES_PATH}?limit=1", headers=tokens["read"]).json()
    assert [item["snapshot_id"] for item in listing["items"]] == [snapshot] and listing["next_offset"] is None
    assert client.get(f"{CASES_PATH}?offset=1", headers=tokens["read"]).json()["items"] == []
    with sessions() as session:
        audit = session.get(InvestigationAudit, request_id)
        assert (audit.actor, audit.action, audit.status_code) == ("download", "evidence:raw", 200)
        evidence = session.scalar(select(EvidenceAudit).where(EvidenceAudit.request_id == str(request_id)))
        assert evidence.actor == "download" and evidence.result["integrity"] == "verified"


def test_fixed_window_limits_are_independent_and_recover(security_lab):
    client, security, _, graphs, batches, tokens = security_lab
    now = [121.0]
    security.identity_limits.clock = security.address_limits.clock = lambda: now[0]
    for _ in range(60):
        assert client.get(CASES_PATH, headers=tokens["read"]).status_code == 200
    query = client.get(CASES_PATH, headers=tokens["read"])
    assert query.status_code == 429 and query.headers["Retry-After"] == "59"
    assert client.get(CASES_PATH, headers=tokens["download"]).status_code == 200
    raw = f"{CASES_PATH}/{graphs['psl']['snapshot_id']}/evidence/{batches['psl']}:1/raw"
    for _ in range(10):
        assert client.get(raw, headers=tokens["download"]).status_code == 200
    assert client.get(raw, headers=tokens["download"]).status_code == 429
    assert client.get(CASES_PATH, headers=tokens["download"]).status_code == 200
    for index in range(20):
        assert client.get(CASES_PATH, headers={"X-Forwarded-For": f"192.0.2.{index}"}).status_code == 401
    assert client.get(CASES_PATH).status_code == 429
    now[0] = 180.0
    assert client.get(CASES_PATH).status_code == 401
    assert client.get(CASES_PATH, headers=tokens["read"]).status_code == 200
    assert client.get(raw, headers=tokens["download"]).status_code == 200


def test_audit_of_tampering_and_fail_closed_raw_delivery(security_lab, caplog):
    client, _, sessions, graphs, batches, tokens = security_lab
    path = f"{CASES_PATH}/{graphs['psl']['snapshot_id']}/evidence/{batches['psl']}:1/raw"
    synthetic = b"changed isolated test evidence bytes"
    with sessions.begin() as session:
        session.get(SourceImportRow, (batches["psl"], 1)).raw_bytes = synthetic
    failed = client.get(path, headers=tokens["download"])
    assert failed.status_code == 409 and synthetic not in failed.content
    with sessions.begin() as session:
        entry = session.get(InvestigationAudit, UUID(failed.headers["X-Request-ID"]))
        assert entry.result == "byte_digest_mismatch" and entry.status_code == 409
        session.get(SourceImportRow, (batches["psl"], 1)).raw_bytes = (FIXTURES / "psl.jsonl").read_bytes().splitlines()[0]
        session.execute(text("""
            ALTER TABLE investigation_audit ADD CONSTRAINT test_audit_unavailable
                CHECK (action <> 'evidence:raw') NOT VALID
        """))
    unavailable = client.get(path, headers=tokens["download"])
    assert unavailable.status_code == 503 and unavailable.json()["detail"] == "Investigation audit unavailable"
    assert synthetic.decode() not in caplog.text
    assert tokens["download"]["Authorization"] not in caplog.text
    assert unavailable.headers["Cache-Control"] == "no-store"



def test_evidence_verification_audit_must_commit_before_raw_delivery(security_lab):
    client, _, sessions, graphs, batches, tokens = security_lab
    with sessions.begin() as session:
        session.execute(text("""
            ALTER TABLE evidence_audit ADD CONSTRAINT test_verify_unavailable
                CHECK (action <> 'verify') NOT VALID
        """))
    path = f"{CASES_PATH}/{graphs['psl']['snapshot_id']}/evidence/{batches['psl']}:1/raw"
    response = client.get(path, headers=tokens["download"])
    assert response.status_code == 503 and response.json()["detail"] == "Investigation storage unavailable"
    assert (FIXTURES / "psl.jsonl").read_bytes().splitlines()[0] not in response.content
    with sessions() as session:
        request = session.get(InvestigationAudit, UUID(response.headers["X-Request-ID"]))
        assert request.result == "storage_unavailable"
