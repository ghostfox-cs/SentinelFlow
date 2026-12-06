import json
from copy import deepcopy
from hashlib import sha256
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from sentinelflow.database import make_engine, make_session_factory
from sentinelflow.entities import read_scenario
from sentinelflow.graph import build_graph
from sentinelflow.ingestion import stage_import
from sentinelflow.investigation import CASES_PATH
from sentinelflow.main import create_app
from sentinelflow.models import EvidenceRecord, CanonicalEvent, GraphSnapshot, SourceImportRow
from sentinelflow.replay import REFERENCE_CASE
from sentinelflow.serialization import json_line


@pytest.fixture
def investigator(postgres_url):
    engine = make_engine(postgres_url)
    try:
        with TestClient(create_app(postgres_url), base_url="http://localhost") as client:
            yield make_session_factory(engine), client
    finally:
        engine.dispose()


def _import(session, connector, lines=None):
    path = REFERENCE_CASE / f"{connector}.jsonl"
    if lines is None:
        lines = path.read_bytes().splitlines(keepends=True)
    return UUID(stage_import(session, connector, lines, path.name)["batch_id"])


def _reference_graph(session):
    batches = [_import(session, connector) for connector in ("psl", "wazuh")]
    return build_graph(session, batches, read_scenario(REFERENCE_CASE / "scenario.json"))


def test_reference_case_exposes_each_supported_edge_and_original_artifact(investigator):
    sessions, client = investigator
    with sessions.begin() as session:
        expected = _reference_graph(session)

    response = client.get(CASES_PATH)
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    index = response.json()
    assert len(index["items"]) == 1 and index["next_offset"] is None
    assert index["items"][0]["case_id"] == "awareness-001"
    case = client.get(index["items"][0]["links"]["case"]).json()
    assert case["snapshot_id"] == expected["snapshot_id"]
    assert case["gaps"] == []
    assert client.post(case["links"]["case"]).status_code == 405

    timeline = client.get(case["links"]["timeline"]).json()
    items = timeline["items"]
    assert [event["event_type"] for event in items] == [
        "email.submitted", "email.link_accessed", "process.created", "network.connection", "email.reported",
    ]
    assert all(event["entity_ids"] for event in items)
    assert all(event["evidence_status_at_build"] == "verified" for event in items)

    graph = client.get(case["links"]["graph"]).json()
    assert graph["edges"] == expected["edges"] and graph["nodes"] == expected["nodes"]
    assert len(graph["edges"]) == 7
    evidence = {item["evidence_ref"]: item for item in graph["evidence"]}
    assert {ref for edge in graph["edges"] for ref in edge["evidence_refs"]} == set(evidence)
    for item in evidence.values():
        response = client.get(item["links"]["detail"])
        assert response.status_code == 200
        detail = response.json()
        assert detail["integrity_status"] == "verified" and detail["sha256"] == item["sha256"]
        download = client.get(detail["links"]["raw"])
        assert download.status_code == 200
        assert download.headers["Content-Type"] == "application/octet-stream"
        assert download.headers["Content-Disposition"].startswith("attachment;")
        assert download.headers["X-Content-Type-Options"] == "nosniff"
        source = (REFERENCE_CASE / item["input_name"]).read_bytes()
        original = source.splitlines()[item["line"] - 1] if item["kind"] == "event" else source
        assert download.content == original
        assert sha256(download.content).hexdigest() == item["sha256"]

    openapi = client.get("/openapi.json").json()
    assert all(set(methods) == {"get"} for path, methods in openapi["paths"].items() if path.startswith(CASES_PATH))


def test_empty_invalid_and_out_of_scope_queries(investigator):
    sessions, client = investigator
    assert client.get(CASES_PATH).json() == {"items": [], "next_offset": None}
    assert client.get(f"{CASES_PATH}/not-a-uuid").status_code == 422
    assert client.get(f"{CASES_PATH}/{uuid4()}/graph").status_code == 404
    assert client.get(f"{CASES_PATH}?limit=0").status_code == 422

    with sessions.begin() as session:
        psl = _import(session, "psl")
        isolated_wazuh = _import(session, "wazuh")
        duplicate_only = _import(session, "psl")
        graph = build_graph(session, [psl])
        empty = build_graph(session, [duplicate_only])

    base = f"{CASES_PATH}/{graph['snapshot_id']}"
    assert client.get(f"{base}/evidence/not-an-evidence-ref").status_code == 422
    assert client.get(f"{base}/evidence/{isolated_wazuh}:1").status_code == 404
    assert client.get(f"{base}/evidence/{isolated_wazuh}:1/raw").status_code == 404
    assert client.get(f"{base}/evidence/{psl}:2147483648").status_code == 404
    assert client.get(f"{base}/evidence/scenario:sha256:{'0' * 64}").status_code == 404
    assert client.get(f"{CASES_PATH}/{empty['snapshot_id']}/timeline").json()["items"] == []
    assert client.get(f"{CASES_PATH}?offset=2").json() == {"items": [], "next_offset": None}
    page = client.get(f"{CASES_PATH}?limit=1").json()
    assert len(page["items"]) == 1 and page["next_offset"] == 1
    remaining = client.get(f"{CASES_PATH}?limit=1&offset=1").json()
    assert len(remaining["items"]) == 1 and remaining["next_offset"] is None
    assert remaining["items"][0]["snapshot_id"] != page["items"][0]["snapshot_id"]


def test_timeline_pagination_retains_fractional_order_and_non_edge_evidence(investigator):
    sessions, client = investigator
    source = json.loads((REFERENCE_CASE / "psl.jsonl").read_bytes().splitlines()[0])
    lifecycle = {key: source[key] for key in ("schema_version", "source", "campaign", "emitted_at")}
    lifecycle["event_type"] = "campaign.created"
    rows = []
    times = ("2026-12-05T10:00:00.123456789Z", "2026-12-05T10:00:00Z", "2026-12-05T10:00:00.123456788Z")
    for time in times:
        row = deepcopy(lifecycle)
        row["event_id"], row["occurred_at"] = str(uuid4()), time
        rows.append(json_line(row))

    with sessions.begin() as session:
        psl = _import(session, "psl", rows)
        graph = build_graph(session, [psl])
        assert graph["edges"] == []
    path = f"{CASES_PATH}/{graph['snapshot_id']}/timeline"
    first = client.get(f"{path}?limit=2").json()
    last = client.get(f"{path}?limit=2&offset={first['next_offset']}").json()
    assert first["next_offset"] == 2 and last["next_offset"] is None
    entries = first["items"] + last["items"]
    assert [entry["occurred_at"] for entry in entries] == [times[1], times[2], times[0]]
    for entry in entries:
        assert entry["entity_ids"] == []
        evidence = client.get(entry["evidence_links"]["detail"]).json()
        assert evidence["event_id"] == entry["event_id"] and evidence["integrity_status"] == "verified"
        assert client.get(evidence["links"]["raw"]).content == rows[evidence["line"] - 1].removesuffix(b"\n")


def test_evidence_bytes_fail_closed_on_changed_event_or_scenario(investigator):
    sessions, client = investigator
    with sessions.begin() as session:
        graph = _reference_graph(session)
        event_item = next(item for item in graph["evidence"] if item["kind"] == "event")
        scenario_item = next(item for item in graph["evidence"] if item["kind"] == "scenario")
        session.execute(text("SET LOCAL session_replication_role = replica"))
        event = session.get(CanonicalEvent, UUID(event_item["event_id"]))
        source_row = session.get(SourceImportRow, (event.origin_batch_id, event.origin_line_number))
        source_row.raw_bytes = b"modified after the graph was saved"
        # A newly calculated digest still differs from the one confirmed in the snapshot.
        event.payload = {
            **event.payload,
            "raw_event": {**event.payload["raw_event"], "payload_sha256": sha256(source_row.raw_bytes).hexdigest()},
        }
        session.get(EvidenceRecord, scenario_item["evidence_ref"]).scenario_bytes = b"modified scenario"

    for item in (event_item, scenario_item):
        path = f"{CASES_PATH}/{graph['snapshot_id']}/evidence/{item['evidence_ref']}"
        response = client.get(path)
        assert response.status_code == 200
        assert response.json()["integrity_status"] == "failed"
        assert response.json()["sha256"] == item["sha256"]
        raw = client.get(f"{path}/raw")
        assert raw.status_code == 409
        assert raw.headers["Content-Type"] == "application/json"
