import json
import sys
from collections import Counter
from copy import deepcopy
from hashlib import sha256
from uuid import UUID, uuid4

import pytest
from sqlalchemy import func, select, update

from sentinelflow.cli import main
from sentinelflow.database import make_engine, make_session_factory
from sentinelflow.entities import read_scenario
from sentinelflow.evidence import EvidenceIntegrityError, export_evidence
from sentinelflow.graph import build_graph, export_graph_scenario, graph_snapshot
from sentinelflow.ingestion import stage_import
from sentinelflow.models import EvidenceRecord, GraphEdge, GraphEdgeEvidence, GraphNode, GraphSnapshot, SourceImportRow
from sentinelflow.replay import REFERENCE_CASE
from sentinelflow.serialization import json_line


@pytest.fixture
def sessions(postgres_url):
    engine = make_engine(postgres_url)
    try:
        yield make_session_factory(engine)
    finally:
        engine.dispose()


def _import(session, connector, lines=None):
    path = REFERENCE_CASE / f"{connector}.jsonl"
    if lines is None:
        lines = path.read_bytes().splitlines()
    report = stage_import(session, connector, lines, path.name)
    assert report["accepted"] == report["received"]
    return UUID(report["batch_id"])


def _relationships(graph):
    return {edge["type"] for edge in graph["edges"]}


def test_reference_snapshot_matches_every_labeled_relation_and_evidence(sessions, postgres_url, monkeypatch, capsys):
    scenario_file = REFERENCE_CASE / "scenario.json"
    with sessions.begin() as session:
        wazuh = _import(session, "wazuh")
        psl = _import(session, "psl")

    monkeypatch.setenv("SENTINELFLOW_DATABASE_URL", postgres_url.render_as_string(hide_password=False))

    def cli(*args):
        monkeypatch.setattr(sys, "argv", ["sentinelflow", *map(str, args)])
        assert main() == 0
        return json.loads(capsys.readouterr().out)

    graph = cli("build-graph", wazuh, psl, "--scenario", scenario_file)
    snapshot_id = UUID(graph["snapshot_id"])
    assert graph["gaps"] == []
    assert len(graph["nodes"]) == 7
    assert len(graph["edges"]) == 7
    assert cli("show-graph", snapshot_id) == graph
    assert cli("build-graph", psl, wazuh, psl, "--scenario", scenario_file) == graph

    expected = json.loads((REFERENCE_CASE / "expected.json").read_bytes())
    golden = [json.loads(line) for line in (REFERENCE_CASE / "canonical.jsonl").read_bytes().splitlines()]
    manager_labels = {
        event["source"]["source_instance_id"]: event["source"]["source_id"]
        for event in golden if event["source"]["source_type"] == "wazuh"
    }

    def label(node):
        kind, key, scope = node["entity_type"], node["native_id"], node["scope"]
        if kind == "host":
            return f"host:{manager_labels[scope['source_instance_id']]}:{key}"
        if kind == "process":
            return f"process:{manager_labels[scope['source_instance_id']]}:{scope['agent_id']}:{key}"
        return f"{kind}:{key}"

    nodes = {node["entity_id"]: label(node) for node in graph["nodes"]}
    evidence = {}
    with sessions() as session:
        for item in graph["evidence"]:
            if item["kind"] == "event":
                raw = export_evidence(session, UUID(item["event_id"]))
                expected_raw = (REFERENCE_CASE / item["input_name"]).read_bytes().splitlines()[item["line"] - 1]
                evidence[item["evidence_ref"]] = f"{item['input_name']}:{item['line']}"
            else:
                raw = export_graph_scenario(session, snapshot_id)
                expected_raw = scenario_file.read_bytes()
                evidence[item["evidence_ref"]] = "scenario.json"
            assert raw == expected_raw and sha256(raw).hexdigest() == item["sha256"]
        for model, count in ((GraphSnapshot, 1), (GraphNode, 7), (GraphEdge, 7), (GraphEdgeEvidence, 8)):
            assert session.scalar(select(func.count()).select_from(model)) == count

    observed = {
        (nodes[edge["from"]], edge["type"], nodes[edge["to"]]): edge for edge in graph["edges"]
    }
    assert set(observed) == {(edge["from"], edge["type"], edge["to"]) for edge in expected["relationships"]}
    for target in expected["relationships"]:
        edge = observed[target["from"], target["type"], target["to"]]
        assert edge["basis"] == target["basis"]
        assert edge["verification_status"] == "supported"
        assert edge["attributes"] == target.get("attributes", {})
        assert {evidence[ref] for ref in edge["evidence_refs"]} == set(target["evidence_refs"])
        if target["basis"] == "derived":
            assert edge["derivation"]["method"] and edge["derivation"]["version"]


def test_partial_and_unverified_evidence_preserve_gaps_and_old_snapshots(sessions):
    scenario = read_scenario(REFERENCE_CASE / "scenario.json")
    with sessions.begin() as session:
        psl = _import(session, "psl")
        partial = build_graph(session, [psl], scenario)
        assert _relationships(partial) == {"submitted_to", "reported", "references", "link_access_observed"}
        assert {"source_evidence_unavailable", "scenario_assignment_unresolved"} <= {
            gap["reason"] for gap in partial["gaps"]
        }

        wazuh = _import(session, "wazuh")
        full = build_graph(session, [psl, wazuh], scenario)
        without_scenario = build_graph(session, [psl, wazuh])
        assert _relationships(without_scenario) == {
            "submitted_to", "reported", "started_process", "network_connection_observed",
        }
        assert without_scenario["gaps"] == [{"reason": "scenario_not_supplied"}]
        assert export_graph_scenario(session, UUID(without_scenario["snapshot_id"])) is None
        session.execute(update(SourceImportRow).where(
            SourceImportRow.batch_id == wazuh, SourceImportRow.line_number == 1,
        ).values(raw_bytes=b"changed after ingestion"))
        rebuilt = build_graph(session, [psl, wazuh], scenario)
        assert "started_process" not in _relationships(rebuilt)
        assert "network_connection_observed" in _relationships(rebuilt)
        assert {"unverified_source_evidence", "process_creation_unobserved"} <= {
            gap["reason"] for gap in rebuilt["gaps"]
        }
        assert rebuilt["snapshot_id"] != full["snapshot_id"]
        assert graph_snapshot(session, UUID(full["snapshot_id"])) == full
        assert build_graph(session, [psl, uuid4()], scenario) is None

        session.execute(update(EvidenceRecord).where(
            EvidenceRecord.evidence_ref == full["scenario"]["evidence_ref"],
        ).values(scenario_bytes=b"modified scenario"))
        with pytest.raises(EvidenceIntegrityError, match="byte_digest_mismatch"):
            export_graph_scenario(session, UUID(full["snapshot_id"]))


def test_graph_keeps_scoped_hosts_separate_and_merges_only_matching_facts(sessions):
    scenario = read_scenario(REFERENCE_CASE / "scenario.json")
    process, network = [json.loads(row) for row in (REFERENCE_CASE / "wazuh.jsonl").read_bytes().splitlines()]
    same = deepcopy(network)
    same["id"] += "-repeat"
    different_port = deepcopy(network)
    different_port["id"] += "-other-port"
    different_port["data"]["win"]["eventdata"]["destinationPort"] = "8443"
    alias = deepcopy(process)
    alias["id"] += "-alias"
    alias["manager"]["name"] = scenario.assignment["wazuh_source_id"]
    peer = deepcopy(network)
    peer["id"] += "-peer"
    peer["agent"]["id"] = "002"

    with sessions.begin() as session:
        psl = _import(session, "psl")
        wazuh = _import(session, "wazuh", map(json_line, (process, network, same, different_port, alias, peer)))
        graph = build_graph(session, [psl, wazuh], scenario)
        assert "assigned_to" not in _relationships(graph)
        assert "scenario_assignment_unresolved" in {gap["reason"] for gap in graph["gaps"]}
        assert "shared_ip" in {item["reason"] for item in graph["review"]}
        assert not (_relationships(graph) & {"clicked", "caused_execution", "resolved_to"})
        network_edges = [edge for edge in graph["edges"] if edge["type"] == "network_connection_observed"]
        assert Counter(edge["attributes"]["destination_port"] for edge in network_edges) == {443: 2, 8443: 1}
        assert sorted(len(edge["evidence_refs"]) for edge in network_edges) == [1, 1, 2]
        assert len({edge["from"] for edge in network_edges}) == 2
