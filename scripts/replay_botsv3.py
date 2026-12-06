"""Register, import, investigate and verify both frozen BOTS v3 slices."""

import argparse
import json
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from uuid import UUID

from scripts.slice_botsv3 import FIXTURES
from sentinelflow.benchmark import _case_sessions
from sentinelflow.botsv3 import MAIL, SMTP, SYSMON
from sentinelflow.database import database_url
from sentinelflow.graph import build_graph
from sentinelflow.ingestion import stage_import
from sentinelflow.packages import export_investigation_package, verify_investigation_package
from sentinelflow.reasoner import run_investigation
from sentinelflow.rule_replay import write_replay_bundle
from sentinelflow.serialization import json_line
from sentinelflow.source_registry import register_source


def replay_case(session, path: Path, expected: dict, output: Path, *, capture_replay: bool = False) -> dict:
    raw = path.read_bytes()
    if len(raw) != expected["bytes"] or sha256(raw).hexdigest() != expected["sha256"]:
        raise ValueError(f"Slice integrity mismatch: {path.name}")
    batches = defaultdict(list)
    sourcetypes = set()
    for number, line in enumerate(raw.splitlines(keepends=True), 1):
        row = json.loads(line)
        sourcetypes.add(row["sourcetype"])
        batches[row["producer_id"]].append((number, line))
    if sourcetypes != {MAIL, SMTP, SYSMON} or sum(map(len, batches.values())) != expected["rows"]:
        raise ValueError(f"Unexpected slice coverage: {path.name}")

    scope = f"botsv3-{path.stem}"
    counts = Counter()
    evidence_lines = {}
    batch_ids = []
    for producer, rows in sorted(batches.items()):
        source = register_source(
            session, "botsv3", scope, producer, producer, tenant="botsv3-public-exercise",
            actor="botsv3-replay", reason="Pinned public source from the C1 slice manifest",
        )
        raw_lines = [line for _, line in rows]
        input_name = f"{path.stem}-{producer}.jsonl"
        options = {"instance_id": UUID(source["instance_id"]), "scope": scope}
        imported = stage_import(session, "botsv3", raw_lines, input_name, **options)
        repeated = stage_import(session, "botsv3", raw_lines, input_name, **options)
        if imported["accepted"] != len(rows) or repeated["duplicate"] != len(rows):
            raise ValueError(f"Import or deduplication failed for {input_name}")
        counts.update(accepted=imported["accepted"], duplicate_on_reimport=repeated["duplicate"])
        batch_ids.append(UUID(imported["batch_id"]))
        for index, (number, _) in enumerate(rows, 1):
            evidence_lines[f"{imported['batch_id']}:{index}"] = f"{path.name}:{number}"

    snapshot = build_graph(session, batch_ids)
    snapshot_id = UUID(snapshot["snapshot_id"])
    run = run_investigation(session, snapshot_id, capture_replay=capture_replay)
    package = export_investigation_package(session, snapshot_id)
    verification = verify_investigation_package(package, expected_snapshot_sha256=snapshot["snapshot_sha256"])
    if not verification["passed"] or any(
        item["integrity_at_build"] != "verified"
        for item in snapshot["input_manifest"]["evidence_index"]
    ):
        raise ValueError(f"Package or source evidence verification failed: {path.name}")
    if run["sufficiency"]["verdict"] != "needs_verification":
        raise ValueError(f"Unexpected closure without verified mail-to-host attribution: {path.name}")

    output.mkdir(parents=True, exist_ok=True)
    (output / f"{path.stem}.package.json").write_bytes(json_line(package))
    if capture_replay:
        write_replay_bundle(session, run, output / f"{path.stem}.replay.json")
    result = {
        "slice": path.name,
        "snapshot_id": str(snapshot_id),
        "snapshot_sha256": snapshot["snapshot_sha256"],
        "source_count": len(batches),
        **counts,
        "verified_rows": len(snapshot["input_manifest"]["evidence_index"]),
        "relations": dict(Counter(edge["type"] for edge in snapshot["edges"])),
        "timestamp_discrepancies": [
            evidence_lines[ref]
            for item in snapshot["review"] if item["reason"] == "botsv3_timestamp_discrepancy"
            for ref in item["evidence_refs"]
        ],
        "verdict": run["sufficiency"]["verdict"],
        "blocking_gaps": run["sufficiency"]["blocking_gaps"],
        "verified_package": verification["passed"],
        "claims": [
            {
                "statement": claim["statement"],
                "evidence": [evidence_lines.get(ref, ref) for ref in claim["evidence_refs"]],
            }
            for claim in run["claims"]
        ],
    }
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--capture-replay", action="store_true", help="Capture private offline rule replay bundles")
    args = parser.parse_args()
    manifest = json.loads((FIXTURES / "manifest.json").read_bytes())
    results = []
    for name, expected in manifest["slices"].items():
        with _case_sessions(database_url()) as sessions, sessions.begin() as session:
            results.append(replay_case(session, FIXTURES / name, expected, args.out, capture_replay=args.capture_replay))
    (args.out / "report.json").write_bytes(json_line({"cases": results}))
    print(json.dumps({"cases": results}, indent=2))


if __name__ == "__main__":
    main()
