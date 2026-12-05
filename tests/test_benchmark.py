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
