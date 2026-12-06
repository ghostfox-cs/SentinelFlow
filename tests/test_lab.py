import json
import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from uuid import uuid4

from fastapi.testclient import TestClient

from sentinelflow import __version__
from sentinelflow.contracts import validate_event
from sentinelflow.main import create_app
from sentinelflow.replay import REFERENCE_CASE


def _read_jsonl(payload: bytes) -> list[dict]:
    return [json.loads(line) for line in payload.splitlines()]


def _create_campaign(client: TestClient) -> str:
    response = client.post("/lab", follow_redirects=False)
    assert response.status_code == 303
    return response.headers["location"]


def _snapshot(client: TestClient, route: str) -> tuple[bytes, bytes, dict]:
    psl = client.get(f"{route}/events.jsonl")
    terminal = client.get(f"{route}/terminal.jsonl")
    for response in (psl, terminal):
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("application/x-ndjson")
        assert response.headers["content-disposition"].startswith("attachment;")
    summary = client.get(f"{route}/summary.json")
    assert summary.status_code == 200
    return psl.content, terminal.content, summary.json()


def test_health_without_database():
    app = create_app("postgresql+psycopg://unused@127.0.0.1:1/unused")
    with TestClient(app, base_url="http://localhost") as client:
        assert client.get("/health").json() == {"status": "ok", "version": __version__}
        assert client.get("/ready").status_code == 503


def test_offline_inbox_and_manual_actions(postgres_url):
    with TestClient(create_app(postgres_url), base_url="http://localhost") as client:
        assert client.get("/ready").json() == {"status": "ready"}
        assert "创建演练活动" in client.get("/lab").text
        assert client.get(f"/lab/{uuid4()}").status_code == 404

        route = _create_campaign(client)
        training = f"{route}/inbox/participant-001/view"
        report = f"{route}/inbox/participant-001/report"
        assert client.post(training).status_code == 409
        assert client.get(f"{route}/terminal.jsonl").status_code == 404
        assert "模拟收件箱" in client.post(f"{route}/start").text
        before = client.get(f"{route}/summary.json").json()
        assert before == {"submitted": 1, "training_views": 0, "reports": 0, "terminal_events": 0}

        for _ in range(2):
            assert "核对发件人的身份" in client.post(training).text
            assert client.post(report, follow_redirects=False).status_code == 303
        assert "已举报" in client.get(route).text
        assert client.get(f"{route}/summary.json").json() == {
            "submitted": 1, "training_views": 1, "reports": 1, "terminal_events": 0,
        }
        manual = _read_jsonl(client.get(f"{route}/events.jsonl").content)
        assert client.post(f"{route}/replay", follow_redirects=False).status_code == 303
        psl, _, summary = _snapshot(client, route)
        assert _read_jsonl(psl) == manual
        assert summary["terminal_events"] == 2


def test_two_replays_match_reference_and_survive_restart(postgres_url):
    fixture_psl = _read_jsonl((REFERENCE_CASE / "psl.jsonl").read_bytes())
    fixture_terminal = _read_jsonl((REFERENCE_CASE / "wazuh.jsonl").read_bytes())
    expected = Counter(event["event_type"] for event in fixture_psl)
    with TestClient(create_app(postgres_url), base_url="http://localhost") as client:
        route = _create_campaign(client)
        assert client.post(f"{route}/replay", follow_redirects=False).status_code == 303
        first = _snapshot(client, route)
        assert client.post(f"{route}/replay", follow_redirects=False).status_code == 303
        assert _snapshot(client, route) == first

    with TestClient(create_app(postgres_url), base_url="http://localhost") as client:
        assert _snapshot(client, route) == first
        another = _create_campaign(client)
        assert client.post(f"{another}/replay", follow_redirects=False).status_code == 303
        other_psl, other_terminal, _ = _snapshot(client, another)

    psl, terminal, summary = first
    events = _read_jsonl(psl)
    for event in events:
        validate_event("phishing", event)
        assert event["campaign"]["campaign_id"] == route.rsplit("/", 1)[-1]
    assert len({event["event_id"] for event in events}) == len(events)
    assert {event["event_id"] for event in events}.isdisjoint(
        event["event_id"] for event in _read_jsonl(other_psl)
    )
    scenario_events = [event for event in events if not event["event_type"].startswith("campaign.")]
    assert [event["event_type"] for event in scenario_events] == [
        event["event_type"] for event in fixture_psl
    ]
    submission, access, report = scenario_events
    assert len({event["message"]["message_id"] for event in scenario_events}) == 1
    assert {event["recipient"]["recipient_id"] for event in scenario_events} == {"participant-001"}
    assert submission["delivery"]["smtp_status"] == "pending"
    assert access["interaction"]["access_classification"] == "unknown"
    assert access["interaction"]["classification_method"] == "not_assessed"
    assert report["report"]["report_channel"] == "training_portal"

    alerts = _read_jsonl(terminal)
    actual_win = [record["data"]["win"] for record in alerts]
    reference_win = [record["data"]["win"] for record in fixture_terminal]
    assert [win["system"]["eventID"] for win in actual_win] == [
        win["system"]["eventID"] for win in reference_win
    ]
    assert len({win["eventdata"]["processGuid"] for win in actual_win}) == 1
    assert actual_win[1]["eventdata"]["destinationIp"] == reference_win[1]["eventdata"]["destinationIp"]
    assert {alert["id"] for alert in alerts}.isdisjoint(alert["id"] for alert in _read_jsonl(other_terminal))

    start = datetime.fromisoformat(submission["occurred_at"])
    for event, offset in zip(scenario_events, (0, 12, 30), strict=True):
        assert datetime.fromisoformat(event["occurred_at"]) - start == timedelta(seconds=offset)
        assert datetime.fromisoformat(event["emitted_at"]) >= datetime.fromisoformat(event["occurred_at"])
    for win, offset in zip(actual_win, (14.125, 15.625), strict=True):
        occurred = datetime.fromisoformat(win["eventdata"]["utcTime"] + "+00:00")
        assert abs(occurred - start - timedelta(seconds=offset)) < timedelta(milliseconds=1)
    assert summary == {
        "submitted": expected["email.submitted"],
        "training_views": expected["link.accessed"],
        "reports": expected["recipient.reported"],
        "terminal_events": len(fixture_terminal),
    }


def test_concurrent_replay_and_local_only_controls(postgres_url):
    app = create_app(postgres_url)
    with TestClient(app, base_url="http://localhost") as client:
        route = _create_campaign(client)
        assert client.post(f"{route}/replay", headers={"origin": "https://external.invalid"}).status_code == 403
        assert client.post(f"{route}/replay", headers={"sec-fetch-site": "cross-site"}).status_code == 403
        assert client.post(f"{route}/replay", headers={"host": "external.invalid"}).status_code == 400
        assert client.post(f"{route}/inbox/example%40external.invalid/view").status_code == 404
        assert client.post(f"{route}/send").status_code == 422
        assert client.get(f"{route}/summary.json").json()["terminal_events"] == 0

        def replay_and_read():
            result = client.post(f"{route}/replay", follow_redirects=False)
            assert result.status_code == 303
            return _snapshot(client, route)

        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(replay_and_read)
            second = pool.submit(replay_and_read)
            assert first.result(timeout=5) == second.result(timeout=5)

        html = client.get(route)
        assert "default-src 'none'" in html.headers["content-security-policy"]
        assert "form-action 'self'" in html.headers["content-security-policy"]
        assert all(path.startswith("/lab") for path in re.findall(r'(?:href|action|src)="([^"]+)"', html.text))
        assert not re.search(r"<(?:input|script|iframe|object|embed)\b", html.text)
