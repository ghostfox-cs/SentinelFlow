"""Build and store evidence-backed graph snapshots for selected import batches."""

from collections import defaultdict
from datetime import UTC, datetime
from hashlib import sha256
from uuid import NAMESPACE_URL, UUID, uuid5

from sqlalchemy import insert, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from sentinelflow.entities import LanlScenario, Scenario, resolve_entities, scenario_summary
from sentinelflow.lanl import CONNECTOR as LANL_CONNECTOR
from sentinelflow.evidence import export_evidence_ref, inspect_evidence, stage_scenario_evidence
from sentinelflow.models import GraphEdge, GraphEdgeEvidence, GraphNode, GraphSnapshot, SnapshotTimeline
from sentinelflow.serialization import json_line, timestamp
from sentinelflow.snapshots import (
    SnapshotIntegrityError, build_snapshot_inputs, require_frozen_snapshot, snapshot_digest, snapshot_id_for_digest, timeline_rows,
)
from sentinelflow.source_registry import LEGACY_SCOPE, resolve_assignment_alias

GRAPH_VERSION = "1.0.0"
DIRECT_RULES = {
    "email.submitted": ("message", "submitted_to", "recipient"),
    "email.delivery_accepted": ("message", "smtp_accepted_for", "recipient"),
    "email.delivery_rejected": ("message", "smtp_rejected_for", "recipient"),
    "email.reported": ("recipient", "reported", "message"),
    "email.smtp_transaction_observed": ("observer", "smtp_transaction_observed_for", "message"),
    "email.trace_observed": ("message", "mail_trace_observed_for", "recipient"),
    "file.created": ("process", "file_creation_observed", "file"),
    "network.flow_observed": ("process", "recorded_flow_to", "peer"),
    "process.created": ("observer", "started_process", "process"),
}


def _content_id(kind: str, value: dict) -> UUID:
    return uuid5(NAMESPACE_URL, f"sentinelflow:{kind}:{GRAPH_VERSION}:{sha256(json_line(value)).hexdigest()}")


def _add_edge(edges, source, relation, target, refs, *, attributes=None, derivation=None):
    fact = {
        "from": source, "type": relation, "to": target, "attributes": attributes or {},
        "basis": "derived" if derivation else "direct_observation",
    }
    edge_id = str(_content_id("graph-edge", fact))
    edge = edges.setdefault(edge_id, {
        "edge_id": edge_id,
        **fact,
        "verification_status": "supported",
        "derivation": derivation,
        "evidence_refs": set(),
    })
    edge["evidence_refs"].update(refs)


def _assignment_edge(session: Session, scenario: Scenario, report: dict, edges: dict, gaps: list[dict]) -> None:
    assignment = scenario.assignment or {}
    recipient, source_id, agent = (assignment.get(key) for key in ("recipient_id", "wazuh_source_id", "agent_id"))
    if not all(isinstance(value, str) and value.strip() for value in (recipient, source_id, agent)):
        gaps.append({"reason": "scenario_assignment_missing_or_invalid"})
        return

    linked_recipients = {
        ref["entity_id"]
        for event in report["events"]
        if any(ref["role"] == "referenced_url" for ref in event["entities"])
        for ref in event["entities"] if ref["role"] == "recipient"
    }
    legacy_alias_target = resolve_assignment_alias(session, "wazuh", LEGACY_SCOPE, source_id)
    registered_alias_cache: dict[str, object] = {}
    users = []
    hosts = []
    for entity in report["entities"]:
        scope = entity["scope"]
        if (
            entity["entity_type"] == "user" and entity["native_id"] == recipient
            and entity["entity_id"] in linked_recipients
        ):
            users.append(entity["entity_id"])
        if entity["entity_type"] == "host" and entity["native_id"] == agent and scope.get("source_type") == "wazuh":
            manager = scope.get("source_id")
            instance = scope.get("source_registration_id")
            declared_instance = assignment.get("source_instance_id")
            if instance:
                scope_id = scope.get("scope_id")
                if scope_id not in registered_alias_cache:
                    registered_alias_cache[scope_id] = (
                        resolve_assignment_alias(session, "wazuh", scope_id, source_id) if scope_id else None
                    )
                alias_target = registered_alias_cache[scope_id]
                alias_match = alias_target is not None and str(alias_target.id) == scope["source_instance_id"]
                if declared_instance == scope["source_instance_id"] and (source_id == manager or alias_match):
                    hosts.append(entity["entity_id"])
            elif declared_instance is None:
                alias_match = (
                    legacy_alias_target is not None
                    and legacy_alias_target.producer_id == manager
                    and legacy_alias_target.producer_instance == scope.get("source_instance_id")
                )
                if source_id == manager or alias_match:
                    hosts.append(entity["entity_id"])

    if len(users) == len(hosts) == 1:
        _add_edge(edges, users[0], "assigned_to", hosts[0], (scenario.evidence_ref,))
    else:
        gaps.append({"reason": "scenario_assignment_unresolved", "recipient_candidates": users, "host_candidates": hosts})


def _event_edges(event: dict, destination: dict | None, scenario: Scenario | None, edges: dict, gaps: list[dict]) -> None:
    roles = {entity["role"]: entity["entity_id"] for entity in event["entities"]}
    event_type = event["event_type"]
    ref = event["source_evidence"]["evidence_ref"]
    if event_type in DIRECT_RULES:
        source, relation, target = DIRECT_RULES[event_type]
        if source in roles and target in roles:
            _add_edge(edges, roles[source], relation, roles[target], (ref,))
        else:
            gaps.append({"reason": "missing_entity_roles", "event_id": event["event_id"], "relation": relation})
    if event_type == "auth.lanl_observed":
        for source, relation, target in (
            ("source_user", "auth_account_observed_at", "destination_host"),
            ("source_host", "authentication_flow_observed_to", "destination_host"),
            ("destination_user", "authentication_target_observed_at", "destination_host"),
        ):
            if source in roles and target in roles:
                _add_edge(edges, roles[source], relation, roles[target], (ref,))
    if event_type == "network.connection":
        if destination is not None and "process" in roles:
            _add_edge(
                edges, roles["process"], "network_connection_observed", destination["address_id"], (ref,),
                attributes={"protocol": destination["protocol"], "destination_port": destination["port"]},
            )
        else:
            gaps.append({"reason": "missing_network_endpoint", "event_id": event["event_id"]})
    if isinstance(scenario, Scenario) and "referenced_url" in roles and "message" in roles:
        message, url = roles["message"], roles["referenced_url"]
        _add_edge(edges, message, "references", url, (scenario.evidence_ref,))
        if event_type == "email.link_accessed":
            _add_edge(
                edges, message, "link_access_observed", url, (ref, scenario.evidence_ref),
                derivation={
                    "method": "match_scoped_message_and_opaque_link_reference",
                    "version": "1.0.0",
                },
            )


def _build(session: Session, report: dict, scenario: Scenario | LanlScenario | None) -> dict:
    edges = {}
    gaps = [
        item for item in report["review"]
        if item["reason"] in {
            "canonical_payload_digest_mismatch", "unverified_source_evidence",
            "scenario_link_unmatched", "scenario_link_ambiguous",
        }
    ]
    destinations = {
        item["event_id"]: item for item in report["network_endpoints"] if item["role"] == "destination"
    }
    evidence = {}
    connectors = set()
    for event in report["events"]:
        source = event["source_evidence"]
        connectors.add(source["connector"])
        evidence[source["evidence_ref"]] = {
            "kind": "event", "event_id": event["event_id"],
            "batch_id": event["batch_id"], "line": event["line"], **source,
        }
        _event_edges(event, destinations.get(event["event_id"]), scenario, edges, gaps)

    botsv3_only = connectors == {"botsv3"}
    identity_case = isinstance(scenario, LanlScenario) or connectors == {LANL_CONNECTOR}
    if identity_case:
        if not isinstance(scenario, LanlScenario):
            gaps.append({"reason": "identity_target_not_supplied"})
    elif botsv3_only:
        gaps.append({"reason": "botsv3_mail_endpoint_attribution_unverified"})
    elif "otrf_sysmon" not in connectors or connectors - {"otrf_sysmon", "network_sensor"}:
        for connector in ("psl", "wazuh"):
            if connector not in connectors:
                gaps.append({"reason": "source_evidence_unavailable", "connector": connector})

    started = {edge["to"] for edge in edges.values() if edge["type"] == "started_process"}
    connected = {edge["from"] for edge in edges.values() if edge["type"] == "network_connection_observed"}
    for process in sorted(connected - started):
        gaps.append({"reason": "process_creation_unobserved", "entity_id": process})
    if not botsv3_only:
        for process in sorted(started - connected):
            gaps.append({"reason": "network_connection_unobserved", "entity_id": process})

    if scenario is None:
        if not botsv3_only and not identity_case:
            gaps.append({"reason": "scenario_not_supplied"})
    else:
        evidence[scenario.evidence_ref] = {"kind": "scenario", **report["scenario"]}
        if isinstance(scenario, Scenario):
            _assignment_edge(session, scenario, report, edges, gaps)
            if not any(edge["type"] == "link_access_observed" for edge in edges.values()):
                gaps.append({"reason": "scenario_link_access_unobserved"})

    review = list(report["review"])
    if isinstance(scenario, LanlScenario):
        review.append({
            "reason": "identity_target_scope",
            "evidence_refs": sorted(event["source_evidence"]["evidence_ref"] for event in report["events"]
                                    if event.get("matches_identity_target")),
        })
    used = set()
    for edge in edges.values():
        edge["evidence_refs"] = sorted(edge["evidence_refs"])
        used.update(edge["evidence_refs"])
    return {
        "graph_version": GRAPH_VERSION,
        "batch_ids": report["batch_ids"],
        "case_id": scenario.case_id if scenario else None,
        "scenario": report["scenario"],
        "gaps": gaps,
        "review": review,
        "nodes": report["entities"],
        "edges": sorted(edges.values(), key=lambda edge: edge["edge_id"]),
        "evidence": [evidence[ref] for ref in sorted(used)],
    }


def build_graph(
    session: Session, batch_ids: list[UUID], scenario: Scenario | LanlScenario | None = None, *,
    supersedes_snapshot_id: UUID | None = None,
) -> dict | None:
    # Exclude writers of canonical inputs while making the multi-query observation.
    # Concurrent builders can share this lock, and the content digest arbitrates publication.
    session.execute(text("LOCK TABLE canonical_events IN SHARE MODE"))
    previous = session.get(GraphSnapshot, supersedes_snapshot_id) if supersedes_snapshot_id else None
    if supersedes_snapshot_id and previous is None:
        raise SnapshotIntegrityError("Previous snapshot was not found")
    if previous and previous.details["case_id"] != (scenario.case_id if scenario else None):
        raise SnapshotIntegrityError("Previous snapshot belongs to another case")
    if previous and scenario is None and not set(previous.details["batch_ids"]).intersection(map(str, batch_ids)):
        raise SnapshotIntegrityError("A case without an explicit ID must share an input batch with its predecessor")

    usable_scenario = scenario
    if scenario:
        stage_scenario_evidence(session, scenario.evidence_ref, scenario.input_name, scenario.raw)
        detail, _ = inspect_evidence(session, scenario.evidence_ref)
        if detail["integrity"] != "verified":
            usable_scenario = None
    report = resolve_entities(session, batch_ids, usable_scenario)
    if report is None:
        return None
    graph = _build(session, report, usable_scenario)
    if scenario and usable_scenario is None:
        graph.update(case_id=scenario.case_id, scenario=scenario_summary(scenario))
        graph["gaps"] = [item for item in graph["gaps"] if item["reason"] != "scenario_not_supplied"]
        graph["gaps"].append({"reason": "scenario_evidence_unavailable", "evidence_ref": scenario.evidence_ref})
    graph["nodes"].sort(key=lambda node: node["entity_id"])
    metadata, timeline = build_snapshot_inputs(session, graph, batch_ids, supersedes_snapshot_id, report)
    graph.update(metadata)
    evidence = {item["evidence_ref"]: item for item in graph["evidence"]}
    bindings = [
        _edge_binding(edge["edge_id"], ref, evidence[ref].get("event_id"), evidence[ref])
        for edge in graph["edges"] for ref in edge["evidence_refs"]
    ]
    digest = snapshot_digest(graph, list(enumerate(timeline)), bindings)
    snapshot_id = snapshot_id_for_digest(digest)
    details = {key: value for key, value in graph.items() if key not in {"nodes", "edges", "evidence"}}
    created = session.scalar(
        pg_insert(GraphSnapshot).values(
            id=snapshot_id, created_at=datetime.now(UTC), details=details, snapshot_sha256=digest,
        ).on_conflict_do_nothing(index_elements=[GraphSnapshot.snapshot_sha256]).returning(GraphSnapshot.id)
    )
    if created is not None:
        _save_components(session, snapshot_id, graph)
        if timeline:
            session.execute(insert(SnapshotTimeline), [
                {"snapshot_id": snapshot_id, "position": position, "details": item}
                for position, item in enumerate(timeline)
            ])
        session.execute(update(GraphSnapshot).where(GraphSnapshot.id == snapshot_id).values(sealed=True))
    return graph_snapshot(session, snapshot_id)


def _edge_binding(edge_id, ref, event_id, details):
    return [edge_id, ref, event_id, details]


def _save_components(session: Session, snapshot_id: UUID, graph: dict) -> None:
    nodes = [{"snapshot_id": snapshot_id, "id": node["entity_id"], "details": node} for node in graph["nodes"]]
    edges = []
    references = []
    evidence = {item["evidence_ref"]: item for item in graph["evidence"]}
    for edge in graph["edges"]:
        edge_id = UUID(edge["edge_id"])
        edges.append({
            "snapshot_id": snapshot_id, "id": edge_id,
            "from_id": edge["from"], "to_id": edge["to"], "relation_type": edge["type"], "basis": edge["basis"],
            "details": {key: edge[key] for key in ("attributes", "derivation", "verification_status")},
        })
        for ref in edge["evidence_refs"]:
            item = evidence[ref]
            references.append({
                "snapshot_id": snapshot_id, "edge_id": edge_id, "evidence_ref": ref,
                "event_id": UUID(item["event_id"]) if item["kind"] == "event" else None,
                "details": item,
            })
    for model, rows in ((GraphNode, nodes), (GraphEdge, edges), (GraphEdgeEvidence, references)):
        if rows:
            session.execute(insert(model), rows)


def graph_snapshot(session: Session, snapshot_id: UUID) -> dict | None:
    snapshot = session.get(GraphSnapshot, snapshot_id)
    if snapshot is None:
        return None
    node_rows = session.execute(
        select(GraphNode.id, GraphNode.details).where(GraphNode.snapshot_id == snapshot_id)
    ).all()
    if snapshot.snapshot_sha256 and any(node_id != details["entity_id"] for node_id, details in node_rows):
        raise SnapshotIntegrityError("snapshot_digest_mismatch")
    nodes = [details for _, details in node_rows]
    refs = defaultdict(list)
    evidence = {}
    bindings = []
    reference_rows = session.scalars(select(GraphEdgeEvidence).where(GraphEdgeEvidence.snapshot_id == snapshot_id))
    for item in reference_rows:
        bindings.append(_edge_binding(str(item.edge_id), item.evidence_ref,
                                      str(item.event_id) if item.event_id else None, item.details))
        refs[item.edge_id].append(item.evidence_ref)
        evidence[item.evidence_ref] = item.details
    edges = [
        {
            "edge_id": str(edge.id), "from": edge.from_id, "type": edge.relation_type, "to": edge.to_id,
            "basis": edge.basis, "evidence_refs": sorted(refs[edge.id]), **edge.details,
        }
        for edge in session.scalars(select(GraphEdge).where(GraphEdge.snapshot_id == snapshot_id).order_by(GraphEdge.id))
    ]
    content = {
        **snapshot.details, "nodes": sorted(nodes, key=lambda item: item["entity_id"]),
        "edges": edges, "evidence": [evidence[ref] for ref in sorted(evidence)],
    }
    if snapshot.snapshot_sha256 is not None:
        digest = snapshot_digest(content, [tuple(row) for row in timeline_rows(session, snapshot_id)],
                                 sorted(bindings, key=lambda row: row[:2]))
        expected_id = snapshot_id_for_digest(digest)
        if (not snapshot.sealed or content.get("snapshot_status") != "frozen"
                or digest != snapshot.snapshot_sha256 or snapshot.id != expected_id):
            raise SnapshotIntegrityError("snapshot_digest_mismatch")
    else:
        if snapshot.sealed or snapshot.details.get("snapshot_status") == "frozen":
            raise SnapshotIntegrityError("snapshot_digest_mismatch")
        content["snapshot_status"] = "legacy_partial"
    return {"snapshot_id": str(snapshot.id), "created_at": timestamp(snapshot.created_at),
            "snapshot_sha256": snapshot.snapshot_sha256, **content}


def export_snapshot(session: Session, snapshot_id: UUID) -> dict | None:
    graph = graph_snapshot(session, snapshot_id)
    if graph is None:
        return None
    require_frozen_snapshot(graph)
    return {"snapshot": graph, "timeline": [details for _, details in timeline_rows(session, snapshot_id)]}


def export_graph_scenario(session: Session, snapshot_id: UUID) -> bytes | None:
    snapshot = session.get(GraphSnapshot, snapshot_id)
    if snapshot is None or snapshot.details["scenario"] is None:
        return None
    graph_snapshot(session, snapshot_id)
    return export_evidence_ref(session, snapshot.details["scenario"]["evidence_ref"])
