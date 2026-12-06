from collections import Counter
from copy import deepcopy

from sentinelflow.benchmark import fixture_lock, load_dataset, materialize, score_predictions


def test_frozen_dataset_has_all_twelve_cases_and_seeded_inputs():
    dataset, gold, rows, lock = load_dataset()
    assert dataset["version"] == "0.1" and dataset["seed"] == 7607
    assert len(dataset["cases"]) == len(gold["cases"]) == len(lock["case_batches"]) == 12
    assert Counter(case["category"] for case in dataset["cases"]) == {
        "positive": 1, "partial": 1, "negative": 10,
    }
    assert materialize(dataset) == rows
    changed = deepcopy(dataset)
    changed["seed"] += 1
    changed_rows = materialize(changed)
    assert changed_rows["peer_connection"] != rows["peer_connection"]
    assert changed_rows["submit"] == rows["submit"]
    assert fixture_lock(changed, changed_rows)["case_batches"] != lock["case_batches"]


def test_scores_penalize_duplicate_predictions_and_distinguish_denominators():
    score = score_predictions(["observed", "missing"], ["observed", "observed", "unexpected"])
    assert score == {
        "tp": 1, "fp": 2, "fn": 1, "precision": 1 / 3, "recall": 1 / 2,
        "precision_denominator": 3, "recall_denominator": 2,
    }


def test_empty_prediction_has_no_precision_denominator():
    score = score_predictions(["expected"], [])
    assert score["precision"] is None and score["precision_denominator"] == 0
    assert score["recall"] == 0 and score["fn"] == 1


def test_hardening_fixture_lock_and_expected_case_ids():
    from sentinelflow.benchmark_hardening import fixture_lock, load_hardening_dataset

    dataset, expected, lock = load_hardening_dataset()
    assert lock == fixture_lock()
    assert dataset["version"] == "0.1.1" and dataset["seed"] == 7618
    assert [case["id"] for case in dataset["cases"]] == list(expected) == [f"B{case:02}" for case in range(1, 9)]


def test_layered_benchmark_is_reproducible_across_isolated_schemas(postgres_url):
    from sentinelflow.benchmark import layered_benchmark

    url = postgres_url.difference_update_query(["options"])
    first = layered_benchmark(url)
    second = layered_benchmark(url)
    assert first == second
    assert first["passed"] and (first["passed_cases"], first["total_cases"]) == (20, 20)
    baseline, hardening = first["layers"]["0.1"], first["layers"]["0.1.1"]
    assert baseline["summary"]["edge_evidence"] == {"verified": 76, "denominator": 76, "ratio": 1.0}
    assert hardening["summary"]["checks"]["fp"] == hardening["summary"]["checks"]["fn"] == 0
    findings = baseline["summary"]["findings"]
    assert findings["tp"] == 36
    assert (findings["fp"], findings["fn"], findings["duplicates"]) == (0, 0, 0)


def test_finding_scores_require_exact_evidence_and_penalize_duplicates():
    from sentinelflow import benchmark

    gap = {"reason": "scenario_link_unmatched", "evidence_refs": ["scenario"]}
    review = {"reason": "nearby_cross_source_events", "event_ids": ["submit", "process"],
              "evidence_refs": ["submit", "process"]}
    expected = {"gaps": [gap], "review": [review]}
    observed = {
        "gaps": [gap, gap, {"reason": "unexpected"}],
        "review": [{**review, "event_ids": ["process", "submit"], "evidence_refs": ["submit", "wrong"]}],
    }
    diagnostics = []
    score = benchmark._score_findings(expected, observed, {}, diagnostics)
    assert (score["tp"], score["fp"], score["fn"], score["duplicates"]) == (1, 3, 1, 1)
    assert diagnostics[0]["missing"][0]["category"] == "review"
    assert diagnostics[0]["missing"][0]["finding"]["evidence_refs"] == ["process", "submit"]
    assert diagnostics[0]["duplicates"][0]["category"] == "gaps"

    diagnostics.clear()
    observed = {"gaps": [gap], "review": [{"reason": review["reason"], "event_ids": ["E2", "E1"],
                                        "evidence_refs": ["R2", "R1"]}]}
    score = benchmark._score_findings(
        expected, observed, {"E1": "submit", "E2": "process", "R1": "submit", "R2": "process"}, diagnostics,
    )
    assert (score["tp"], score["fp"], score["fn"], score["duplicates"]) == (2, 0, 0, 0)
    assert not diagnostics
