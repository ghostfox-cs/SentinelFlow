"""Verify Phase 2 acceptance outputs without a database or network."""

import argparse
import json
from hashlib import sha256
from pathlib import Path

from sentinelflow.contracts import ROOT
from sentinelflow.packages import verify_investigation_package
from sentinelflow.rule_replay import replay_investigation_bundle


DATA = ROOT / "fixtures/benchmark/v0.2"
ABLATIONS = {
    "H1_no_graph": "ablation_no_graph_H1",
    "H2_fixed_order": "ablation_fixed_order_H2",
    "H3_no_sufficiency_gate": "ablation_no_sufficiency_gate_H3",
}


def read_json(path):
    return json.loads(path.read_bytes())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_slices(directory):
    manifest = read_json(directory / "manifest.json")["slices"]
    for name, expected in manifest.items():
        raw = (directory / name).read_bytes()
        require(
            len(raw) == expected["bytes"] and len(raw.splitlines()) == expected["rows"]
            and sha256(raw).hexdigest() == expected["sha256"],
            f"Frozen fixture does not match its manifest: {name}",
        )
    return manifest


def verify_benchmark(report):
    definition = read_json(DATA / "cases.json")
    require(report["benchmark_version"] == definition["version"], "Benchmark version mismatch")
    specs = {case["id"]: case for case in definition["cases"]}
    require(len(specs) == 12, "Benchmark v0.2 must contain 12 case IDs")
    otrf = verify_slices(DATA / "real_slices")
    require(len(otrf) == 4 and set(otrf) == {
        case["slice"] for case in specs.values() if case["source_kind"] == "real_otrf"
    }, "OTRF case and slice coverage mismatch")
    require(report["ablations"].keys() == ABLATIONS.keys(), "Missing or unexpected ablation report")
    full = report["full"]
    require(full["config"] == "full_phase2", "Missing full benchmark configuration")
    require(full["citation_coverage"] == 1.0, "Full configuration citation coverage must be 100%")
    missing_telemetry = [case["id"] for case in specs.values() if case["missing_key_telemetry"]]
    require(bool(missing_telemetry), "Benchmark has no missing-telemetry cases")
    require(
        full["missing_telemetry_cases"] == len(missing_telemetry)
        and full["improper_closure_rate"] <= 0.05,
        "Missing-telemetry coverage or improper closure limit failed",
    )

    expected = {}
    configs = [full, *(report["ablations"][name] for name in ABLATIONS)]
    for config_name, config in zip(("full_phase2", *ABLATIONS.values()), configs, strict=True):
        cases = config["cases"]
        require(config["config"] == config_name, f"Unexpected configuration: {config_name}")
        require(config["case_count"] == len(cases) == len(specs) and {case["case_id"] for case in cases} == specs.keys(),
                f"Missing or duplicate cases in {config_name}")
        require(config["security_failures"] == 0, f"Security regressions in {config_name}")
        for case in cases:
            name = f"benchmark/{config_name}-{case['case_id']}.replay.json"
            expected[name] = (case["predicted_verdict"], config_name == ABLATIONS["H3_no_sufficiency_gate"])

    full_cases = {case["case_id"]: case for case in full["cases"]}
    improper_closures = sum(full_cases[case]["predicted_verdict"] == "supported" for case in missing_telemetry)
    require(
        full["improper_closures"] == improper_closures
        and full["improper_closure_rate"] == round(improper_closures / len(missing_telemetry), 4),
        "Missing-telemetry closure metrics do not match case results",
    )
    return expected


def verify_bots(report):
    manifest = verify_slices(DATA / "botsv3")
    cases = report["cases"]
    by_name = {case["slice"]: case for case in cases}
    require(len(cases) == len(by_name) == len(manifest) == 2 and by_name.keys() == manifest.keys(),
            "BOTS v3 replay reports must cover both frozen slices")
    expected = {}
    for name, entry in manifest.items():
        case = by_name[name]
        require(case["verified_package"] is True and case["source_count"] == 3
                and case["accepted"] == case["duplicate_on_reimport"] == case["verified_rows"] == entry["rows"],
                f"BOTS v3 source, evidence or import checks failed: {name}")
        require(case["verdict"] == "needs_verification"
                and "botsv3_mail_endpoint_attribution_unverified" in case["blocking_gaps"],
                f"Unexpected BOTS v3 evidence treatment: {name}")
        expected[f"bots/{Path(name).stem}.replay.json"] = (case["verdict"], False)
    require(by_name["birthday-link.jsonl"]["timestamp_discrepancies"] == ["birthday-link.jsonl:8"],
            "BOTS v3 timestamp discrepancy was not preserved")
    return expected


def verify_demo(replays, reports):
    runs = [read_json(reports / f"demo-{attempt}.json") for attempt in (1, 2)]
    first, second = runs
    for key in ("snapshot_id", "snapshot_sha256"):
        require(first[key] == second[key], "Repeated demo did not reuse the same frozen snapshot")
    require(first["run_id"] != second["run_id"], "Repeated demo did not produce two investigation runs")
    for attempt, run in enumerate(runs, start=1):
        package = read_json(replays / f"demo-{attempt}.package.json")
        report = (replays / f"demo-{attempt}.md").read_bytes()
        verification = verify_investigation_package(package, expected_snapshot_sha256=run["snapshot_sha256"])
        require(
            verification["passed"] and verification["report_verified"] and verification["verdict"] == "supported"
            and run["run_id"] == package["run_id"] and run["package_sha256"] == package["package_sha256"]
            and report == package["report_markdown"].encode("utf-8"),
            f"Demo package or report verification failed on attempt {attempt}",
        )
    return first["snapshot_sha256"]


def verify_acceptance(replays, reports):
    benchmark = read_json(reports / "benchmark-v02.json")
    bots = read_json(reports / "bots-report.json")
    expected = {**verify_benchmark(benchmark), **verify_bots(bots), "demo.replay.json": ("supported", False)}
    actual = {path.relative_to(replays).as_posix() for path in replays.rglob("*.replay.json")}
    require(actual == expected.keys(),
            f"Replay coverage mismatch. Missing: {sorted(expected.keys() - actual)}. Extra: {sorted(actual - expected.keys())}")
    demo_hash = verify_demo(replays, reports)
    bots_hashes = {f"bots/{Path(case['slice']).stem}.replay.json": case["snapshot_sha256"] for case in bots["cases"]}
    snapshots = {**bots_hashes, "demo.replay.json": demo_hash}
    results = {}
    for name, (verdict, ungated) in sorted(expected.items()):
        result = replay_investigation_bundle(
            read_json(replays / name), expected_snapshot_sha256=snapshots.get(name), allow_ungated=ungated,
        )
        require(result["passed"] and result["verdict"] == verdict
                and result["sufficiency_gate_enabled"] is not ungated, f"Offline acceptance failed: {name}")
        results[name] = result
    return {
        "passed": True,
        "replay_count": len(results),
        "demo_runs_verified": 2,
        "draft_label_benchmark_passed": benchmark["passed"],
        "results": results,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("replays", type=Path)
    parser.add_argument("reports", type=Path)
    args = parser.parse_args()
    try:
        report = verify_acceptance(args.replays, args.reports)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(json.dumps({"passed": False, "error": str(error)}, indent=2))
        return 1
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
