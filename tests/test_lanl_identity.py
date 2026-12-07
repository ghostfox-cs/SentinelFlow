import json
from pathlib import Path
from uuid import UUID, uuid4

from fastapi.testclient import TestClient

from sentinelflow.graph import build_graph
from sentinelflow.entities import parse_scenario, read_scenario
from sentinelflow.ingestion import stage_import
from sentinelflow.main import create_app
from sentinelflow.packages import export_investigation_package, verify_investigation_package
from sentinelflow.planner import PlanStep
from sentinelflow.reasoner import run_investigation
from sentinelflow.rule_replay import replay_investigation_bundle, write_replay_bundle
from sentinelflow.serialization import json_line

FIXTURE = Path("fixtures/benchmark/v0.3/lanl-identity")


def test_real_slice_browser_intake_grounded_login_and_open_compromise(postgres_url):
    scenario = json.loads((FIXTURE / "scenario.json").read_bytes())
    auth = (FIXTURE / "auth.jsonl").read_bytes()
    target_row = next(row for row in auth.splitlines() if json.loads(row)["source_line"] == 29776465)
    with TestClient(create_app(postgres_url), base_url="http://localhost") as client:
        headers = {"Content-Type": "application/x-ndjson"}
        upload = json_line(scenario) + auth
        path = f"/api/v1/intake/lanl?request_id={uuid4()}"
        receipt = client.post(path, headers=headers, content=upload)
        assert receipt.status_code == 201, receipt.text
        assert receipt.json()["accepted"] == 240
        assert client.post(path, headers=headers, content=upload).json() == receipt.json()
        assert client.post(path, headers=headers, content=upload + b"{}\n").status_code == 409
        invalid = client.post(f"/api/v1/intake/lanl?request_id={uuid4()}", headers=headers,
                              content=json_line(scenario) + b"{}\n")
        assert invalid.status_code == 422 and invalid.json()["detail"]["rejected"] == 1
        crossed = client.post(f"/api/v1/intake/lanl?request_id={uuid4()}", content=upload,
                              headers={**headers, "Origin": "https://untrusted.invalid"})
        assert crossed.status_code == 403
        assert len(client.get("/api/v1/cases").json()["items"]) == 1

        case = f"/api/v1/cases/{receipt.json()['snapshot_id']}"
        analysis = client.get(f"{case}/analysis").json()
        assert {item["kind"]: item["status"] for item in analysis["hypotheses"]} == {
            "identity_network_logon": "supported", "account_compromise": "inconclusive",
        }
        claim = analysis["claims"][0]
        assert claim["basis"] == "direct_observation"
        assert "29776465" in claim["statement"]
        ref = next(ref for ref in claim["evidence_refs"] if not ref.startswith("scenario:"))
        assert client.get(f"{case}/evidence/{ref}/raw").content == target_row
        result = analysis["sufficiency"]
        assert result["verdict"] == "needs_verification"
        assert result["target_hypothesis_kind"] == "account_compromise"
        assert result["blocking_gaps"] == ["identity_independent_corroboration_unavailable"]
        timeline = [item for offset in (0, 100, 200)
                    for item in client.get(f"{case}/timeline", params={"offset": offset, "limit": 100}).json()["items"]]
        assert len(timeline) == 240
        assert [item["source_line"] for item in timeline] == sorted(item["source_line"] for item in timeline)
        graph = client.get(f"{case}/graph").json()
        target_scope = next(row for row in graph["review"] if row["reason"] == "identity_target_scope")
        assert ref in target_scope["evidence_refs"]
        assert any(row["evidence_ref"] == ref and row["source_line"] == 29776465 for row in timeline)
        assert all(row["dataset_second"] == 151648 and row["occurred_at"] is None for row in timeline)
        assert client.get(f"{case}/report").status_code == 200


def test_planner_scope_budget_and_offline_replay(postgres_url, tmp_path):
    class ScriptedPlanner:
        planner_id = "lanl-fixture-planner-v1"

        def plan(self, context):
            assert context.interface_version == "1.0.0"
            assert context.domain == "identity"
            assert 0 < len(context.evidence) <= 64
            assert all(item.event_type == "auth.lanl_observed" for item in context.evidence)
            return PlanStep("inspect_timeline")

    app = create_app(postgres_url)
    path = tmp_path / "identity.replay.json"
    with app.state.sessions.begin() as session:
        with (FIXTURE / "auth.jsonl").open("rb") as data:
            imported = stage_import(session, "lanl_auth", data, "auth.jsonl")
        assert imported["accepted"] == 240
        batches = [UUID(imported["batch_id"])]
        graph = build_graph(session, batches, read_scenario(FIXTURE / "scenario.json"))
        run = run_investigation(session, UUID(graph["snapshot_id"]), planner=ScriptedPlanner(),
                                budget_limit=1, capture_replay=True)
        assert run["reasoner_id"] == ScriptedPlanner.planner_id
        assert run["ruleset_version"] == "1.4.0"
        assert [step["guardrail_decision"] for step in run["actions"]] == ["allowed", "denied"]
        assert run["actions"][1]["guardrail_reason"] == "investigation_budget_exceeded"
        assert run["budget_used"] == 1
        package = export_investigation_package(session, UUID(graph["snapshot_id"]))
        assert verify_investigation_package(package)["passed"]
        write_replay_bundle(session, run, path)

        graph_without_target = build_graph(session, batches)
        untargeted = run_investigation(session, UUID(graph_without_target["snapshot_id"]))
        assert untargeted["claims"] == []
        assert "identity_target_not_supplied" in untargeted["sufficiency"]["blocking_gaps"]
        scenario = json.loads((FIXTURE / "scenario.json").read_bytes())
        target = scenario["target"]
        target["source_host"], target["destination_host"] = target["destination_host"], target["source_host"]
        reverse = build_graph(session, batches, parse_scenario(json_line(scenario), "reverse.json"))
        reverse_run = run_investigation(session, UUID(reverse["snapshot_id"]))
        assert not reverse_run["claims"]
        assert "identity_target_success_unobserved" in reverse_run["sufficiency"]["blocking_gaps"]

        class InvalidPlanner:
            planner_id = "invalid-action-fixture"

            def plan(self, context):
                return None if context.history else {"skill": "inspect_timeline"}

        denied = run_investigation(session, UUID(graph["snapshot_id"]), planner=InvalidPlanner())
        assert denied["actions"][0]["guardrail_reason"] == "skill_not_in_allowlist"
        assert denied["budget_used"] == 0
    replay = replay_investigation_bundle(json.loads(path.read_bytes()))
    assert replay["passed"], replay
