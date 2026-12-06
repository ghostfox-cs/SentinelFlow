import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from sqlalchemy import func, select

from sentinelflow.connectors import RejectedRow
from sentinelflow.database import make_engine, make_session_factory
from sentinelflow.evidence import inspect_evidence
from sentinelflow.graph import build_graph
from sentinelflow.ingestion import stage_import
from sentinelflow.models import CanonicalEvent
from sentinelflow.serialization import json_line
from sentinelflow.source_registry import administer_source, register_source, source_audit

SOURCE = Path("fixtures/contracts/cases/awareness-001/wazuh.jsonl")
ACTOR = {"actor": "reviewer", "reason": "fixture identity verified"}


@pytest.fixture
def sessions(postgres_url):
    engine = make_engine(postgres_url)
    try:
        yield make_session_factory(engine)
    finally:
        engine.dispose()


def _register(session, scope, name):
    return UUID(register_source(session, "wazuh", scope, name, name, **ACTOR)["instance_id"])


def _ingest(session, instance, scope, event):
    return stage_import(session, "wazuh", [json_line(event)], "test.jsonl", instance_id=instance,
                        scope=scope, allow_local=False)


def test_instances_and_aliases_are_scoped_and_keep_first_source_evidence(sessions):
    event = json.loads(SOURCE.read_bytes().splitlines()[0])
    manager = event["manager"]["name"]
    with sessions.begin() as session:
        first = _register(session, "env-a", manager)
        second = _register(session, "env-b", manager)
        left = _ingest(session, first, "env-a", event)
        right = _ingest(session, second, "env-b", event)
        assert left["records"][0]["canonical_event_id"] != right["records"][0]["canonical_event_id"]
        graph = build_graph(session, [UUID(left["batch_id"]), UUID(right["batch_id"])])
        hosts = [item for item in graph["nodes"] if item["entity_type"] == "host"]
        assert {item["scope"]["source_instance_id"] for item in hosts} == {str(first), str(second)}
        assert all(edge["type"] == "started_process" for edge in graph["edges"])
        assert len(graph["edges"]) == 2
        administer_source(session, first, "alias", producer="approved-alt", producer_instance="approved-alt", **ACTOR)
    alias = {**event, "manager": {**event["manager"], "name": "approved-alt"}}

    def import_alias(_):
        with sessions.begin() as session:
            return _ingest(session, first, "env-a", alias)

    with ThreadPoolExecutor(2) as pool:
        repeated = list(pool.map(import_alias, range(2)))
    assert all(batch["duplicate"] == 1 and batch["source_bindings"][0]["matched_by"] == "approved_alias"
               for batch in repeated)
    with sessions.begin() as session:
        conflict = _ingest(session, first, "env-a", {**alias, "location": "distinct-content"})
        assert conflict["conflict"] == 1
        original_ref = f"{left['batch_id']}:1"
        detail, raw = inspect_evidence(session, f"{conflict['batch_id']}:1")
        assert detail["conflicts_with_ref"] == original_ref and raw is not None
        assert inspect_evidence(session, original_ref)[1] == json_line(event).rstrip(b"\n")
        assert session.scalar(select(func.count()).select_from(CanonicalEvent)) == 2


def test_alias_collision_wrong_scope_unknown_producer_and_retirement_fail_closed(sessions):
    event = json.loads(SOURCE.read_bytes().splitlines()[0])
    manager = event["manager"]["name"]
    with sessions.begin() as session:
        first = _register(session, "env-a", manager)
        second = _register(session, "env-a", "other-manager")
        with pytest.raises(RejectedRow, match="already reserved"):
            administer_source(session, second, "alias", producer=manager, producer_instance=manager, **ACTOR)
        cases = [
            (None, None, event, "source_unregistered"),
            (uuid4(), "env-a", event, "source_unregistered"),
            (first, "env-b", event, "source_scope_mismatch"),
            (first, "env-a", {**event, "scope_id": "env-b"}, "source_scope_mismatch"),
            (second, "env-a", event, "source_identity_mismatch"),
        ]
        for instance, scope, source, code in cases:
            report = _ingest(session, instance, scope, source)
            assert report["records"][0]["error_code"] == code
        administer_source(session, first, "retire", **ACTOR)
        retired = _ingest(session, first, "env-a", event)
        assert retired["records"][0]["error_code"] == "source_inactive"
        assert source_audit(session, first)["records"][-1]["action"] == "retire"
        assert session.scalar(select(func.count()).select_from(CanonicalEvent)) == 0
