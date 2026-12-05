# Phase 1 verification

## Contract review

The canonical and PSL v1.0.0 contracts were accepted as the Phase 1 baseline on 2026-12-05. The review resolved timestamp quality and source identity semantics, secret-like keys, pseudonymous recipient IDs, interaction confirmation, and SMTP status and code consistency.

The contract validator passed two schemas, seven valid fixtures and thirteen expected rejections locally and in [GitHub Actions run 10](https://github.com/ghostfox-cs/SentinelFlow/actions/runs/47523996724). The Task 02 reference case later added five linked Canonical Event expectations.

## Task 03 lab replay (G1)

The original run used Python 3.12, PostgreSQL 16.2 and loopback Uvicorn. Both lab migrations applied and Alembic confirmed that the schema matched the models. Two HTTP replays of the same activity produced identical bytes and counts. Each run recorded one inbox submission, one training view, one report and two simulated terminal observations in line with the Task 02 case.

| Historical export | Rows | SHA-256 of the LF-delimited HTTP download |
|---|---:|---|
| [PSL JSONL][psl-export] | 5 | `27a4bec82c9340a54cf35e9f257053b13c5eb013bccf72988db5a08b09a8f1c2` |
| [Terminal JSONL][terminal-export] | 2 | `2ea2f8ad47b5dca8834ec898caf0cf38751bc6b8827a228076103d4b77862258` |

All five PSL rows passed the frozen schema. Four integration tests covered manual actions, persistence across restart, concurrent replay, request origin and local page controls.

To reproduce, [start the lab](../README.md#windows-本地部署), create and start an activity, replay twice and compare the SHA-256 values of both original downloads. Check the counts on the activity page or at `/lab/<activity-id>/summary.json`. New activities generate their own event identities and timestamps.

## Task 04 offline import (D04)

PostgreSQL 16.2 upgraded from Alembic revision `0002` to `0003` and retained the earlier activity and its two terminal replay records. Alembic confirmed the resulting schema matched the models.

| Import | Received | Accepted | Rejected |
|---|---:|---:|---:|
| Task 02 Wazuh reference | 2 | 2 | 0 |
| Task 02 PSL reference | 3 | 3 | 0 |
| Task 03 terminal download | 2 | 2 | 0 |
| Task 03 PSL download | 5 | 5 | 0 |
| Wazuh reference with malformed JSON inserted on line 2 | 3 | 2 | 1 |

Line 2 of the mixed file produced `invalid_json` and line 3 was accepted. The CLI reloaded each saved batch with identical results. The [original import manifests][import-manifests] preserve the captured outcomes. Run the [import examples](../README.md#运行演练与导入样本) to reproduce the reference imports.

The combined run passed eight integration tests covering both source profiles, lab exports, invalid fields, malformed JSON and transaction rollback. The contract validator passed the twenty baseline fixtures and the linked reference case. Wazuh acceptance covered synthetic Sysmon Event IDs 1 and 3. Windows Docker Compose startup was pending verification on the target machine at the time of the milestone.

[psl-export]: https://github.com/ghostfox-cs/SentinelFlow/blob/dd51887360cd5bc308384c278675902326ea32c318a632da6db90175a32138a1/fixtures/psl/task03-g1/psl.jsonl
[terminal-export]: https://github.com/ghostfox-cs/SentinelFlow/blob/dd51887360cd5bc308384c278675902326ea32c318a632da6db90175a32138a1/fixtures/psl/task03-g1/terminal.jsonl
[import-manifests]: https://github.com/ghostfox-cs/SentinelFlow/blob/dd51887360cd5bc308384c278675902326ea32c318a632da6db90175a32138a1/fixtures/imports/task04/manifests.json
