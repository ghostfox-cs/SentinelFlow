"""Exercise the local SentinelFlow deployment and write a pre-acceptance report."""

import argparse
import json
import os
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import UUID

from sentinelflow import __version__
from sentinelflow.contracts import validate_event
from sentinelflow.investigation_security import CASES_PATH
from sentinelflow.replay import REFERENCE_CASE
from sentinelflow.serialization import json_line, source_line_bytes

SUMMARY = {"submitted": 1, "training_views": 1, "reports": 1, "terminal_events": 2}
RELATIONS = {
    "submitted_to", "reported", "assigned_to", "references",
    "link_access_observed", "started_process", "network_connection_observed",
}


class AcceptanceError(ValueError):
    """A recorded acceptance check did not meet its expected outcome."""


def _require(condition: bool, detail: str) -> None:
    if not condition:
        raise AcceptanceError(detail)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class LocalHTTP:
    def __init__(self, base: str, token: str | None = None):
        base = base.rstrip("/")
        parts = urlsplit(base)
        _require(
            parts.scheme == "http" and parts.hostname in {"127.0.0.1", "localhost"}
            and parts.username is None and not (parts.path or parts.query or parts.fragment),
            "Use an HTTP service on 127.0.0.1 or localhost",
        )
        self.base = base
        self.token = token
        self.opener = build_opener(ProxyHandler({}), NoRedirect())

    def request(self, path: str, *, status=200, post=False, headers=None):
        _require(path.startswith("/") and not path.startswith("//"), f"Expected a local route, got {path!r}")
        request_headers = dict(headers or {})
        route = path.partition("?")[0]
        if self.token and (route == CASES_PATH or route.startswith(f"{CASES_PATH}/")):
            request_headers["Authorization"] = f"Bearer {self.token}"
        req = Request(self.base + path, data=b"" if post else None, headers=request_headers)
        try:
            response = self.opener.open(req, timeout=10)
        except HTTPError as error:
            response = error
        with response:
            _require(response.code == status, f"{path}: HTTP {response.code}, expected {status}")
            return response.headers, response.read()

    def json(self, path: str):
        return json.loads(self.request(path)[1])


def _command(*args, code=0) -> dict:
    run = subprocess.run(
        [sys.executable, "-m", *map(str, args)], capture_output=True, check=False, timeout=120,
    )
    _require(run.returncode == code,
             f"{' '.join(map(str, args))}: exit {run.returncode}, expected {code}. {run.stderr.decode(errors='replace').strip()}")
    return json.loads(run.stdout)


def _lab_replay(http: LocalHTTP) -> tuple[dict, dict[str, bytes]]:
    ready = http.json("/ready")
    _require(ready == {"status": "ready"}, f"Unexpected readiness response: {ready}")
    headers, _ = http.request("/lab", status=303, post=True)
    route = f"/lab/{UUID(headers['Location'].rsplit('/', 1)[-1])}"
    replay = f"{route}/replay"
    http.request(replay, status=403, post=True, headers={"Origin": "http://external.invalid"})

    def replay_exports():
        http.request(replay, status=303, post=True)
        return {
            "psl": http.request(f"{route}/events.jsonl")[1],
            "wazuh": http.request(f"{route}/terminal.jsonl")[1],
        }, http.json(f"{route}/summary.json")

    exports, counts = replay_exports()
    _require(replay_exports() == (exports, counts), "The second replay changed the bytes or activity counts")
    _require(counts == SUMMARY, f"Unexpected activity summary: {counts}")
    return {
        "activity_id": route.rsplit("/", 1)[-1], "replays": 2, "byte_exact": True,
        "cross_origin_status": 403, "activity_counts": counts,
        "exports": {name: {"rows": len(raw.splitlines()), "sha256": sha256(raw).hexdigest()}
                    for name, raw in exports.items()},
    }, exports


def _ingest(exports: dict[str, bytes], directory: Path) -> tuple[dict, dict]:
    batches = {}
    summaries = {}
    for connector, raw in exports.items():
        path = directory / f"{connector}.jsonl"
        path.write_bytes(raw)
        initial = _command("sentinelflow.cli", f"ingest-{connector}", path)
        repeated = _command("sentinelflow.cli", f"ingest-{connector}", path)
        count = len(raw.splitlines())
        _require(initial["accepted"] == count and initial["received"] == count,
                 f"{connector}: expected {count} valid imports, got {initial['accepted']}")
        _require(repeated["duplicate"] == count and repeated["received"] == count and repeated["accepted"] == 0,
                 f"{connector}: repeat created new events or failed to identify duplicates")
        _require([row["canonical_event_id"] for row in initial["records"]]
                 == [row["canonical_event_id"] for row in repeated["records"]],
                 f"{connector}: repeat did not link the original event IDs")
        export = subprocess.run(
            [sys.executable, "-m", "sentinelflow.cli", "export-canonical", initial["batch_id"]],
            capture_output=True, check=True, timeout=30,
        )
        events = [json.loads(line) for line in export.stdout.splitlines()]
        _require(len(events) == count, f"{connector}: wrong canonical export count")
        for event in events:
            validate_event("canonical", event)
        batches[connector] = (initial["batch_id"], path)
        summaries[connector] = {"batch_id": initial["batch_id"], "accepted": count, "valid_schema": count,
                                "duplicate_correct": repeated["duplicate"], "repeat_new": repeated["accepted"]}
    return summaries, batches


def _scenario(exports: dict[str, bytes], activity_id: str, directory: Path) -> Path:
    scenario = json.loads((REFERENCE_CASE / "scenario.json").read_bytes())
    access = next(
        event for event in map(json.loads, exports["psl"].splitlines()) if event["event_type"] == "link.accessed"
    )
    endpoint = json.loads(exports["wazuh"].splitlines()[0])
    # Use the activity's identifiers with the same inert training URL as the reference fixture.
    scenario["case_id"] = f"acceptance-{activity_id}"
    scenario["assignment"] = {
        "recipient_id": access["recipient"]["recipient_id"],
        "wazuh_source_id": endpoint["manager"]["name"],
        "agent_id": endpoint["agent"]["id"],
    }
    scenario["message_link"].update(
        message_id=access["message"]["message_id"],
        tracking_token_id=access["interaction"]["tracking_token_id"],
    )
    path = directory / "scenario.json"
    path.write_bytes(json_line(scenario))
    return path


def _locate_case(http: LocalHTTP, snapshot_id: str) -> dict:
    route = "/api/v1/cases"
    while route:
        page = http.json(route)
        found = next((item for item in page["items"] if item["snapshot_id"] == snapshot_id), None)
        if found is not None:
            return http.json(found["links"]["case"])
        offset = page["next_offset"]
        route = f"/api/v1/cases?offset={offset}" if offset is not None else None
    raise AcceptanceError(f"Saved snapshot {snapshot_id} not found in case list")


def _graph_api(http: LocalHTTP, batches: dict, scenario: Path) -> tuple[dict, dict, dict]:
    snapshot = _command("sentinelflow.cli", "build-graph", *(batch for batch, _ in batches.values()),
                        "--scenario", scenario)
    case = _locate_case(http, snapshot["snapshot_id"])
    graph = http.json(case["links"]["graph"])
    _require(graph["edges"] == snapshot["edges"] and graph["nodes"] == snapshot["nodes"],
             "API graph disagrees with the saved snapshot")
    _require(len(graph["edges"]) == len(RELATIONS) and {edge["type"] for edge in graph["edges"]} == RELATIONS,
             "Graph is missing a core relationship or has an unexpected relationship")
    _require(not graph["gaps"], f"Unexpected evidence gaps: {graph['gaps']}")
    timeline = http.json(case["links"]["timeline"])
    _require(len(timeline["items"]) == 7 and timeline["next_offset"] is None,
             "Expected seven events in the live case timeline")
    return {
        "snapshot_id": graph["snapshot_id"], "case_id": case["case_id"], "nodes": len(graph["nodes"]),
        "relationships": sorted(RELATIONS), "timeline_events": len(timeline["items"]),
    }, graph, timeline


def _verify_evidence(http: LocalHTTP, batches: dict, scenario: Path, graph: dict, timeline: dict) -> dict:
    rows = {
        path.name: [source_line_bytes(line) for line in path.read_bytes().splitlines(keepends=True)]
        for _, path in batches.values()
    }
    graph_links = {item["evidence_ref"]: item["links"] for item in graph["evidence"]}
    edge_refs = {ref for edge in graph["edges"] for ref in edge["evidence_refs"]}
    _require(edge_refs == set(graph_links) and all(edge["evidence_refs"] for edge in graph["edges"]),
             "The API evidence list does not cover all graph relationships")
    links = {event["evidence_ref"]: event["evidence_links"] for event in timeline["items"]} | graph_links
    for ref, paths in links.items():
        detail = http.json(paths["detail"])
        raw = http.request(paths["raw"])[1]
        expected = scenario.read_bytes() if detail["kind"] == "scenario" else rows[detail["input_name"]][detail["line"] - 1]
        _require(detail["evidence_ref"] == ref and detail["integrity_status"] == "verified"
                 and raw == expected and sha256(raw).hexdigest() == detail["sha256"],
                 f"Evidence {ref} did not resolve to verified original bytes")

    batch_id, source = batches["wazuh"]
    altered = source.with_name("changed-wazuh.jsonl")
    altered.write_bytes(b" " + source.read_bytes())
    check = _command("sentinelflow.cli", "verify-evidence", batch_id, "--file", altered, code=1)
    _require(check["failed"] == 1 and check["records"][0]["file"]["status"] == "hash_mismatch",
             "The deliberately modified source row did not produce the expected hash mismatch")
    saved = _command("sentinelflow.cli", "evidence-report", check["verification_id"])
    _require(saved == check, "The failed integrity result could not be read back")
    return {
        "verified_artifacts": len(links), "covered_edges": len(graph["edges"]), "edge_refs": len(edge_refs),
        "modified_sample_failures": check["failed"], "verification_id": check["verification_id"],
    }


def run(base_url: str, report: dict) -> None:
    token = os.environ.get("SENTINELFLOW_ACCEPTANCE_TOKEN")
    if token:
        rejected_headers, _ = LocalHTTP(base_url).request(CASES_PATH, status=401)
        _require(rejected_headers.get("WWW-Authenticate") == "Bearer", "Controlled API did not challenge anonymous access")
        report["investigation_access"] = {"mode": "controlled", "anonymous_status": 401}
    else:
        report["investigation_access"] = {"mode": "local"}
    http = LocalHTTP(base_url, token)
    with TemporaryDirectory(prefix="sentinelflow-acceptance-") as temporary:
        directory = Path(temporary)
        report["stage"] = "G1"
        report["g1"], exports = _lab_replay(http)
        report["stage"] = "G2"
        report["g2"], batches = _ingest(exports, directory)
        report["stage"] = "G3"
        scenario = _scenario(exports, report["g1"]["activity_id"], directory)
        report["g3"], graph, timeline = _graph_api(http, batches, scenario)
        report["stage"] = "G4"
        report["g4"] = _verify_evidence(http, batches, scenario, graph, timeline)
        if token:
            report["investigation_access"]["authorized_raw"] = report["g4"]["verified_artifacts"]
    report["stage"] = "benchmark"
    benchmark = _command("sentinelflow.benchmark")
    negatives = [case for case in benchmark["cases"] if case["category"] == "negative"]
    _require(benchmark["g3_passed"] and benchmark["passed"] and len(negatives) >= 9,
             "Benchmark did not meet the G3 threshold or required negative-case count")
    report["benchmark"] = benchmark
    report["stage"] = "complete"
    report["functional_passed"] = True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--revision", help="Git revision of the deployed source")
    args = parser.parse_args()
    report = {"application_version": __version__, "revision": args.revision, "functional_passed": False}
    try:
        run(args.base_url, report)
    except (ValueError, KeyError, IndexError, StopIteration, URLError, OSError, subprocess.SubprocessError) as error:
        report["failure"] = str(error) or type(error).__name__
    print(json.dumps(report, indent=2))
    return 0 if report["functional_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
