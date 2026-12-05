import json
import sys
from copy import deepcopy
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select, update

from sentinelflow.cli import main
from sentinelflow.contracts import validate_event
from sentinelflow.database import make_engine, make_session_factory
from sentinelflow.entities import read_scenario, resolve_entities
from sentinelflow.ingestion import stage_import
from sentinelflow.models import CanonicalEvent, SourceImportRow
from sentinelflow.replay import REFERENCE_CASE
from sentinelflow.serialization import json_line


@pytest.fixture
def sessions(postgres_url):
    engine = make_engine(postgres_url)
    try:
        yield make_session_factory(engine)
    finally:
        engine.dispose()


def _import(session, connector, lines):
    result = stage_import(session, connector, lines, f"{connector}.jsonl")
    assert result["received"] == result["accepted"], result
    return UUID(result["batch_id"])


def _labeled_key(entity, wazuh_labels):
    kind, native, scope = entity["entity_type"], entity["native_id"], entity["scope"]
    if kind == "host":
        registration = wazuh_labels[scope["source_instance_id"], native]
        return f"host:{registration}:{native}"
    if kind == "process":
        agent = scope["agent_id"]
        registration = wazuh_labels[scope["source_instance_id"], agent]
        return f"process:{registration}:{agent}:{native}"
    return f"{kind}:{native}"


def test_resolve_cli_covers_the_frozen_reference_case(sessions, postgres_url, monkeypatch, capsys):
    with sessions.begin() as session:
        batches = [
            _import(session, connector, (REFERENCE_CASE / f"{connector}.jsonl").read_bytes().splitlines())
            for connector in ("wazuh", "psl")
        ]

    monkeypatch.setenv("SENTINELFLOW_DATABASE_URL", postgres_url.render_as_string(hide_password=False))
    monkeypatch.setattr(
        sys, "argv", ["sentinelflow", "resolve-entities", *map(str, batches),
                     "--scenario", str(REFERENCE_CASE / "scenario.json")],
    )
    assert main() == 0
    report = json.loads(capsys.readouterr().out)
    expected = json.loads((REFERENCE_CASE / "expected.json").read_text())["entities"]
    golden = [json.loads(line) for line in (REFERENCE_CASE / "canonical.jsonl").read_bytes().splitlines()]
    wazuh_labels = {
        (event["source"]["source_instance_id"], event["attributes"]["agent_id"]): event["source"]["source_id"]
        for event in golden if event["source"]["source_type"] == "wazuh"
    }
    projected = {_labeled_key(entity, wazuh_labels): entity for entity in report["entities"]}
    assert len(projected) == len(report["entities"]) == 7
    assert set(projected) == {entity["id"] for entity in expected} | {"ip:192.0.2.15"}

    batch_locations = {str(batch): f"{connector}.jsonl" for batch, connector in zip(batches, ("wazuh", "psl"))}
    observations = {event["event_id"]: event for event in report["events"]}
    evidence_locations = {
        evidence_ref: f"{batch_locations[event['batch_id']]}:{event['line']}"
        for event in observations.values() for evidence_ref in event["evidence_refs"]
    }
    evidence_locations[report["scenario"]["evidence_ref"]] = "scenario.json"
    for annotated in expected:
        entity = projected[annotated["id"]]
        assert entity["entity_type"] == annotated["type"]
        assert set(annotated["evidence_refs"]) <= {evidence_locations[ref] for ref in entity["evidence_refs"]}

    endpoints = {(item["role"], item["address"], item["protocol"], item["port"])
                 for item in report["network_endpoints"]}
    assert endpoints == {("source", "192.0.2.15", "tcp", 51400), ("destination", "198.51.100.25", "tcp", 443)}
    assert any(item["reason"] == "nearby_cross_source_events" for item in report["review"])

    with sessions() as session:
        repeated = resolve_entities(session, [*reversed(batches), batches[0]], read_scenario(REFERENCE_CASE / "scenario.json"))
        assert repeated == report
        without_scenario = resolve_entities(session, batches)
        assert all(entity["entity_type"] != "url" for entity in without_scenario["entities"])
        for canonical in session.scalars(select(CanonicalEvent)):
            refs = observations[str(canonical.id)]["entities"]
            validate_event("canonical", {**canonical.payload, "entities": refs})


def test_shared_ip_and_account_names_remain_scoped(sessions):
    network = json.loads((REFERENCE_CASE / "wazuh.jsonl").read_bytes().splitlines()[1])
    rows = []
    for i, (manager, agent, account, sid) in enumerate([
        ("manager-a", "001", "ACME\\analyst", "S-1-5-21-111-1001"),
        ("manager-a", "002", "LAB\\Analyst", "S-1-5-21-222-1001"),
        ("manager-b", "001", "ACME\\analyst", "S-1-5-21-111-1001"),
        ("manager-a", "001", "ACME\\analyst", "S-1-5-21-111-1001"),
        ("manager-a", "001", "same-name", None),
        ("manager-a", "002", "same-name", None),
    ]):
        raw = deepcopy(network)
        raw["id"] = f"scoped-{i}"
        raw["manager"]["name"] = manager
        raw["agent"]["id"] = agent
        data = raw["data"]["win"]["eventdata"]
        data.update(user=account)
        if sid:
            data["userSid"] = sid
        rows.append(json_line(raw))

    with sessions.begin() as session:
        batch = _import(session, "wazuh", rows)
        report = resolve_entities(session, [batch])

    entities = report["entities"]
    for kind in ("host", "process", "user"):
        assert len([entity for entity in entities if entity["entity_type"] == kind]) == 3
    shared = [entity for entity in entities if entity["native_id"] == "198.51.100.25"]
    assert len(shared) == 3
    assert len({item["identity_scope"] for item in shared}) == 3
    assert any(
        item["reason"] == "shared_ip" and set(item["entity_ids"]) == {entity["entity_id"] for entity in shared}
        for item in report["review"]
    )
    assert any(item["reason"] == "same_account_name" and len(item["entity_ids"]) == 3 for item in report["review"])
    unresolved = [item for item in report["review"] if item["reason"] == "account_without_stable_id"]
    assert len(unresolved) == 2
    assert len({item["event_ids"][0] for item in unresolved}) == 2
    host_matches = [entity for entity in entities if entity["entity_type"] == "host"
                    and entity["native_id"] == "001" and entity["scope"]["source_id"] == "manager-a"]
    assert len(host_matches) == 1 and len(host_matches[0]["event_ids"]) == 3


def test_scenario_requires_an_unambiguous_scoped_link(sessions, tmp_path):
    link = json.loads((REFERENCE_CASE / "psl.jsonl").read_bytes().splitlines()[1])
    second = deepcopy(link)
    second["event_id"] = str(uuid4())
    second["source"]["source_instance_id"] = "other-instance"
    with sessions.begin() as session:
        batch = _import(session, "psl", [json_line(link), json_line(second)])
        scenario = read_scenario(REFERENCE_CASE / "scenario.json")
        result = resolve_entities(session, [batch], scenario)
        assert len([entity for entity in result["entities"] if entity["entity_type"] == "user"]) == 2
        assert len([entity for entity in result["entities"] if entity["entity_type"] == "email"]) == 2
        assert all(entity["entity_type"] != "url" for entity in result["entities"])
        assert any(item["reason"] == "scenario_link_ambiguous" for item in result["review"])
        assert any(item["reason"] == "same_account_name" for item in result["review"])

        unrelated = deepcopy(link)
        unrelated["event_id"] = str(uuid4())
        unrelated["interaction"]["tracking_token_id"] = "other-link"
        other_batch = _import(session, "psl", [json_line(unrelated)])
        result = resolve_entities(session, [other_batch], scenario)
        assert all(entity["entity_type"] != "url" for entity in result["entities"])
        assert any(item["reason"] == "scenario_link_unmatched" for item in result["review"])

    bad = tmp_path / "invalid.json"
    bad.write_text('{"case_id":"demo","message_link":{"message_id":"message","tracking_token_id":"ref","url":"file:///test"}}')
    with pytest.raises(ValueError, match="valid HTTP"):
        read_scenario(bad)


def test_resolver_flags_unverified_evidence_and_unknown_batches(sessions):
    source = (REFERENCE_CASE / "wazuh.jsonl").read_bytes().splitlines()
    with sessions.begin() as session:
        batch = _import(session, "wazuh", source)
        session.execute(update(SourceImportRow).where(
            SourceImportRow.batch_id == batch, SourceImportRow.line_number == 1,
        ).values(raw_bytes=b"updated after capture"))
        report = resolve_entities(session, [batch])
        assert [event["line"] for event in report["events"]] == [2]
        assert any(item["reason"] == "unverified_source_evidence" for item in report["review"])
        assert resolve_entities(session, [batch, uuid4()]) is None
