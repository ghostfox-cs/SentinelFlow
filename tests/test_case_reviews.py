import json
from secrets import token_hex
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from psycopg import sql
from sqlalchemy import select

from sentinelflow.database import make_engine

from sentinelflow.investigation_security import secret_digest
from sentinelflow.main import create_app
from sentinelflow.models import InvestigationAudit



@pytest.fixture
def review_connections(postgres_url):
    engine = make_engine(postgres_url)
    reader, writer = (f"sf_{kind}_{uuid4().hex}" for kind in ("reader", "writer"))
    password = token_hex(24)
    roles = [sql.Identifier(reader), sql.Identifier(writer)]
    both = sql.SQL(", ").join(roles)
    try:
        with engine.begin() as connection:
            db = connection.connection.driver_connection
            schema = sql.Identifier(db.execute("SELECT current_schema()").fetchone()[0])
            for role in roles:
                db.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(role, sql.Literal(password)))
            db.execute(sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(schema, both))
            db.execute(sql.SQL("GRANT SELECT ON ALL TABLES IN SCHEMA {} TO {}").format(schema, both))
            db.execute(sql.SQL("GRANT INSERT ON evidence_audit TO {}").format(both))
            db.execute(sql.SQL("GRANT INSERT ON investigation_audit TO {}").format(roles[0]))
            db.execute(sql.SQL("GRANT INSERT ON case_review_submissions, case_review_decisions TO {}").format(roles[1]))
        yield tuple(postgres_url.set(username=role, password=password) for role in (reader, writer))
    finally:
        with engine.begin() as connection:
            db = connection.connection.driver_connection
            for name, role in zip((reader, writer), roles):
                if db.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (name,)).fetchone():
                    db.execute(sql.SQL("DROP OWNED BY {}").format(role))
                    db.execute(sql.SQL("DROP ROLE {}").format(role))
        engine.dispose()


def test_review_roles_evidence_and_gate(postgres_url, review_connections, monkeypatch, tmp_path):
    local_app = create_app(postgres_url)
    with TestClient(local_app, base_url="http://localhost") as local:
        def create_case(name):
            response = local.post("/api/v1/intake/submissions", json={
                "request_id": str(uuid4()), "module": "psl", "case_name": name,
            })
            assert response.status_code == 201, response.text
            return response.json()["snapshot_id"]

        snapshot = create_case("Scoped mail investigation")
        other = create_case("Other investigation")
        case = f"/api/v1/cases/{snapshot}"
        path = f"/api/v1/reviews/{snapshot}"
        local_review = local.get(path).json()
        assert not local_review["can_submit"]
        run_id = local_review["run_id"]
        gate = local.get(f"{case}/sufficiency").json()
        assert "gap:smtp_acceptance_unobserved" in local_review["targets"]
        timeline = local.get(f"{case}/timeline").json()["items"]
        evidence = next(item["evidence_ref"] for item in timeline if item["event_type"] == "email.submitted")
        foreign = local.get(f"/api/v1/cases/{other}/timeline").json()["items"][0]["evidence_ref"]

    causal_ref = next(item["evidence_ref"] for item in timeline if item["source_type"] == "wazuh")

    salt = b"t" * 16
    headers = {}
    accounts = {}
    for name, role, char in (("viewer", "viewer", "V"), ("analyst", "analyst", "A"),
                             ("reviewer", "compliance_reviewer", "R"),
                             ("case-admin", "case_admin", "C")):
        secret = char * 44
        accounts[name] = {
            "role": role, "actions": ["investigation:read"], "case_ids": [], "snapshot_ids": [snapshot],
            "all_cases": False, "verifiers": [{"salt": salt.hex(), "sha256": secret_digest(salt, secret)}],
        }
        headers[name] = {"Authorization": f"Bearer {name}.{secret}"}

    account_file = tmp_path / "accounts.json"
    account_file.write_text(json.dumps({"schema_version": "1.0.0", "accounts": accounts}))
    monkeypatch.setenv("SENTINELFLOW_API_MODE", "controlled")
    monkeypatch.setenv("SENTINELFLOW_API_ACCOUNTS_FILE", str(account_file))
    reader, writer = review_connections
    monkeypatch.delenv("SENTINELFLOW_REVIEW_DATABASE_URL", raising=False)
    read_only_app = create_app(reader)
    payload = {
        "id": str(uuid4()), "run_id": run_id, "target": "gap:smtp_acceptance_unobserved",
        "finding": "supported", "notes": "Queue delivery was investigated with the original source records.",
        "evidence_refs": [evidence],
    }
    with TestClient(read_only_app, base_url="http://localhost") as client:
        review = client.get(path, headers=headers["case-admin"]).json()
        assert not review["write_enabled"] and not review["can_submit"] and not review["can_decide"]
        assert client.post(path, json=payload, headers=headers["case-admin"]).status_code == 403

    monkeypatch.setenv("SENTINELFLOW_REVIEW_DATABASE_URL", reader.render_as_string(hide_password=False))
    with TestClient(create_app(reader), base_url="http://localhost") as client:
        assert client.get("/ready").status_code == 503

    monkeypatch.setenv("SENTINELFLOW_REVIEW_DATABASE_URL", writer.render_as_string(hide_password=False))
    controlled_app = create_app(reader)
    with TestClient(controlled_app, base_url="http://localhost") as client:
        assert client.get("/ready").status_code == 200
        assert client.get(path).status_code == 401
        review = client.get(path, headers=headers["case-admin"]).json()
        assert review["account"] == {"name": "case-admin", "role": "case_admin"}
        assert review["write_enabled"] and review["can_submit"] and review["can_decide"]
        assert client.get(f"/api/v1/reviews/{other}", headers=headers["case-admin"]).status_code == 404
        assert client.post(path, json=payload, headers=headers["viewer"]).status_code == 403
        assert client.post(path, json=payload, headers=headers["reviewer"]).status_code == 403
        assert client.post(path, json=payload, headers=headers["analyst"]).json() == {
            "detail": "A scoped SMTP acceptance record is required",
        }
        assert client.post(path, json={**payload, "finding": "insufficient", "evidence_refs": [foreign]},
                           headers=headers["analyst"]).status_code == 404

        payload["finding"] = "insufficient"
        submitted = client.post(path, json=payload, headers=headers["case-admin"])
        assert submitted.status_code == 201, submitted.text
        assert submitted.json()["actor"] == "case-admin"
        assert client.post(path, json=payload, headers=headers["case-admin"]).json() == submitted.json()
        decision_path = f"{path}/{payload['id']}/decision"
        decision = {"run_id": run_id, "outcome": "accept", "notes": "The submission correctly documents missing SMTP acceptance."}
        assert client.post(decision_path, json=decision, headers=headers["analyst"]).status_code == 403
        assert client.post(decision_path, json=decision, headers=headers["case-admin"]).status_code == 403
        assert client.post(decision_path, json={**decision, "run_id": str(uuid4())},
                           headers=headers["reviewer"]).status_code == 409
        accepted = client.post(decision_path, json=decision, headers=headers["reviewer"])
        assert accepted.status_code == 200, accepted.text
        assert accepted.json()["decision"]["actor"] == "reviewer"
        assert client.post(decision_path, json={**decision, "outcome": "return"},
                           headers=headers["reviewer"]).status_code == 409

        review_list = client.get(path, params={"run_id": run_id}, headers=headers["viewer"]).json()
        assert review_list["items"] == [accepted.json()]
        causal = {**payload, "id": str(uuid4()), "target": "relation:cross_source_causality",
                  "finding": "supported", "evidence_refs": [evidence]}
        assert client.post(path, json=causal, headers=headers["analyst"]).json() == {
            "detail": "Causal review requires records from two different sources",
        }
        causal["evidence_refs"].append(causal_ref)
        assert client.post(path, json=causal, headers=headers["analyst"]).status_code == 201
        assert client.get(f"{case}/sufficiency", headers=headers["viewer"]).json() == gate
        assert client.get(f"/api/v1/reviews/{other}", headers=headers["reviewer"]).status_code == 404
        with controlled_app.state.sessions() as session:
            audit = session.scalar(select(InvestigationAudit).where(
                InvestigationAudit.actor == "reviewer", InvestigationAudit.action == "review:decide",
                InvestigationAudit.status_code == 200,
            ))
            assert str(audit.snapshot_id) == snapshot
