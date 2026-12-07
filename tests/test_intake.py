from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from sentinelflow import intake
from sentinelflow.evidence import EvidenceIntegrityError
from sentinelflow.main import create_app
from sentinelflow.models import Campaign, CaseSubmission, GraphSnapshot, InvestigationRun, SourceImportBatch

INTAKE = "/api/v1/intake"


def _submission(**overrides):
    return {"request_id": str(uuid4()), "module": "psl", "case_name": "可疑邮件举报演练", **overrides}


@pytest.fixture
def client(postgres_url):
    with TestClient(create_app(postgres_url), base_url="http://localhost") as client:
        yield client


def test_new_case_concurrent_retry_produces_one_verified_investigation(client):
    assert client.get(f"{INTAKE}/modules").json()["modules"][0]["id"] == "psl"
    assert client.get("/api/v1/cases").json()["items"] == []
    submission = _submission()
    with ThreadPoolExecutor(max_workers=2) as executor:
        receipts = list(executor.map(lambda _: client.post(f"{INTAKE}/submissions", json=submission), range(2)))
    assert sorted(response.status_code for response in receipts) == [200, 201]
    assert receipts[0].json() == receipts[1].json()
    snapshot_id = receipts[0].json()["snapshot_id"]
    items = client.get("/api/v1/cases").json()["items"]
    assert [(item["snapshot_id"], item["case_id"]) for item in items] == [(snapshot_id, submission["case_name"])]

    route = f"/api/v1/cases/{snapshot_id}"
    timeline = client.get(f"{route}/timeline").json()["items"]
    assert {item["source_type"] for item in timeline} == {"phishing_simulation_lab", "wazuh"}
    decision = client.get(f"{route}/sufficiency").json()
    assert decision["verdict"] == "needs_verification"
    assert "smtp_acceptance_unobserved" in decision["blocking_gaps"]
    report = client.get(f"{route}/report")
    assert report.status_code == 200, report.text
    assert report.json()["verification"]["report_verified"]
    assert client.get(f"{route}/package").status_code == 200
    assert client.post(f"{INTAKE}/submissions", json={**submission, "case_name": "另一个名称"}).status_code == 409
    with client.app.state.sessions() as session:
        assert session.scalar(select(func.count()).select_from(InvestigationRun)) == 1
        assert session.scalar(select(func.count()).select_from(Campaign)) == 1


def test_existing_replay_can_be_submitted_from_lab_without_changing_source(client):
    lab_route = client.post("/lab", follow_redirects=False).headers["location"]
    activity = lab_route.rsplit("/", 1)[1]
    sources = f"{INTAKE}/modules/psl/sources"
    submission = _submission(source_id=activity)
    assert client.post(f"{INTAKE}/submissions", json=submission).status_code == 404
    assert client.get(sources).json()["items"] == []
    client.post(f"{lab_route}/replay", follow_redirects=False)
    console = f"/lab/console?activity={activity}"
    assert console in client.get(lab_route).text
    assert client.get(console, follow_redirects=False).headers["location"] == f"/analyst?activity={activity}"
    assert client.get(sources).json()["items"][0]["id"] == activity
    before = {name: client.get(f"{lab_route}/{name}.jsonl").content for name in ("events", "terminal")}
    response = client.post(f"{INTAKE}/submissions", json=submission)
    assert response.status_code == 201, response.text
    assert client.get(f"/api/v1/cases/{response.json()['snapshot_id']}/report").status_code == 200
    assert all(client.get(f"{lab_route}/{name}.jsonl").content == raw for name, raw in before.items())
    assert len(client.get(sources).json()["items"]) == 1


def test_intake_rejects_invalid_submissions_and_rolls_back_pipeline_failure(client, monkeypatch):
    route = f"{INTAKE}/submissions"
    submission = _submission()
    assert client.post(route, json=submission, headers={"origin": "http://external.invalid"}).status_code == 403
    assert client.post(route, json={**submission, "case_name": "  "}).status_code == 422
    assert client.post(route, json={**submission, "module": "unavailable"}).status_code == 404

    def fail_after_snapshot(*_args):
        raise EvidenceIntegrityError("failed verification")

    with monkeypatch.context() as patch:
        patch.setattr(intake, "run_investigation", fail_after_snapshot)
        assert client.post(route, json=submission).status_code == 409
        with client.app.state.sessions() as session:
            for model in (Campaign, CaseSubmission, GraphSnapshot, InvestigationRun, SourceImportBatch):
                assert session.scalar(select(func.count()).select_from(model)) == 0

    assert client.post(route, json=submission).status_code == 201


def test_controlled_mode_disables_intake(monkeypatch):
    monkeypatch.setattr("sentinelflow.main.configured_accounts", dict)
    with TestClient(create_app(), base_url="http://localhost") as client:
        assert client.get(f"{INTAKE}/modules").json() == {"mode": "controlled", "modules": []}
        assert client.get(f"{INTAKE}/modules/psl/sources").status_code == 403
        assert client.post(f"{INTAKE}/submissions", json=_submission()).status_code == 403
