import json

import pytest

from scripts.replay_botsv3 import replay_case
from scripts.slice_botsv3 import FIXTURES
from sentinelflow.botsv3 import validate_botsv3
from sentinelflow.connectors import RejectedRow
from sentinelflow.database import make_engine, make_session_factory
from sentinelflow.ingestion import stage_import


@pytest.mark.parametrize("case, rows, skewed_rows", [
    ("birthday-link", 8, ["birthday-link.jsonl:8"]),
    ("financial-plan", 4, []),
])
def test_real_botsv3_cases_use_registered_evidence_and_preserve_gaps(postgres_url, tmp_path, case, rows, skewed_rows):
    filename = f"{case}.jsonl"
    expected = json.loads((FIXTURES / "manifest.json").read_bytes())["slices"][filename]
    path = FIXTURES / filename
    engine = make_engine(postgres_url)
    try:
        with make_session_factory(engine).begin() as session:
            unregistered = stage_import(session, "botsv3", [path.read_bytes().splitlines()[0]], "unregistered.jsonl")
            assert unregistered["rejected"] == 1
            result = replay_case(session, path, expected, tmp_path)
    finally:
        engine.dispose()

    assert result["accepted"] == result["duplicate_on_reimport"] == result["verified_rows"] == rows
    assert result["source_count"] == 3
    assert result["timestamp_discrepancies"] == skewed_rows
    assert "mail_trace_observed_for" in result["relations"]
    assert "smtp_transaction_observed_for" in result["relations"]
    assert "started_process" in result["relations"]
    assert result["verdict"] == "needs_verification"
    assert result["blocking_gaps"] == ["botsv3_mail_endpoint_attribution_unverified"]
    assert result["verified_package"]

    package = json.loads((tmp_path / f"{case}.package.json").read_bytes())
    edges = package["snapshot"]["edges"]
    smtp_message = next(edge["to"] for edge in edges if edge["type"] == "smtp_transaction_observed_for")
    traced_messages = {edge["from"] for edge in edges if edge["type"] == "mail_trace_observed_for"}
    assert smtp_message in traced_messages
    assert len(traced_messages) == (2 if case == "financial-plan" else 1)
    assert not any(edge["type"] in {"assigned_to", "link_access_observed"} for edge in edges)


def test_botsv3_projection_rejects_missing_fields_unscoped_time_and_unredacted_extras():
    record = json.loads((FIXTURES / "birthday-link.jsonl").read_bytes().splitlines()[0])
    for bad in (
        {**record, "data": {"status": "delivered"}},
        {**record, "occurred_at": "2018-08-20T09:58:40"},
        {**record, "data": {**record["data"], "content_body": "unredacted"}},
    ):
        with pytest.raises(RejectedRow, match="Invalid fields|UTC offset"):
            validate_botsv3(bad)
