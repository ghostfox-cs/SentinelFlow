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

Line 2 of the mixed file produced `invalid_json` and line 3 was accepted. The CLI reloaded each saved batch with identical results. The [original import manifests][import-manifests] preserve the captured outcomes. Run the [import examples](../README.md#通过-cli-导入-wazuh-和-psl-jsonl) to reproduce the reference imports.

The combined run passed eight integration tests covering both source profiles, lab exports, invalid fields, malformed JSON and transaction rollback. The contract validator passed the twenty baseline fixtures and the linked reference case. Wazuh acceptance covered synthetic Sysmon Event IDs 1 and 3. Windows Docker Compose startup was pending verification on the target machine at the time of the milestone.

## Task 05 canonical normalization (D05)

A fresh PostgreSQL 16.2 database applied Alembic through revision `0004`. Alembic confirmed the schema matched the models. The readiness and lab routes passed against the migrated database.

| CLI run | Accepted | Duplicate | Conflict | Rejected |
|---|---:|---:|---:|---:|
| First Wazuh reference import | 2 | 0 | 0 | 0 |
| Repeat Wazuh reference import | 0 | 2 | 0 | 0 |
| First PSL reference import | 3 | 0 | 0 | 0 |
| Repeat PSL reference import | 0 | 3 | 0 | 0 |
| Wazuh mixed input | 0 | 1 | 1 | 1 |
| PSL mixed input | 0 | 1 | 1 | 1 |

Each mixed file contained one reformatted source object, one changed object with the same identity, and one malformed JSON line. Each returned exit code `1`. Repeat imports returned `0` and created zero canonical events. First-batch exports returned all five expected events across the two sources. The reference expectations matched event types, actions, outcomes, UTC occurrence times and mapped attributes.

Twelve PostgreSQL integration tests passed. Coverage includes original and conflicting source bytes, concurrent overlapping batches, rollback after an interrupted read, and readability of a saved Task 04 batch after migration. Both schemas and all twenty contract fixtures also passed validation. See the [CLI import instructions](../README.md#通过-cli-导入-wazuh-和-psl-jsonl) for reproduction.

## Task 06 raw evidence verification (D08)

On PostgreSQL 16.2, Alembic applied revision `0005` and found the database schema matched the models. A Task 05 batch upgraded from `0004` retained all three canonical events and acquired resolvable evidence IDs.

| Acceptance check | Observed result |
|---|---|
| G2 pre-acceptance on the Task 02 reference case | All 2 Wazuh and 3 PSL rows produced valid canonical events. Repeating the inputs added zero canonical events. Invalid rows kept their line-specific rejection reasons. |
| G4 source coverage | 5 of 5 canonical events had resolvable original bytes and a recorded SHA-256. |
| G4 original sample verification | All 5 stored records and all 5 matching source-file lines passed verification. |
| G4 modified sample verification | Changing line 1 in each copied source file produced a file hash mismatch and exit code `1`. The unchanged lines and stored bytes still verified. |
| G4 damaged storage verification | An altered stored row produced a storage hash mismatch even against an intact source file. |

Sixteen PostgreSQL integration tests passed. The tests also covered missing source lines, BOM and CRLF handling, byte-exact export, and retrieval of both passing and failing reports. Both schemas and all twenty contract fixtures passed validation. The [CLI walkthrough](../README.md#通过-cli-定位和核验证据) reproduces evidence lookup and verification.

## Task 07 scoped entity resolution (D06)

On PostgreSQL 16.2, the CLI resolved the five Wazuh and PSL canonical events from the Task 02 case. The comparison matched all six labeled entities and their annotated evidence references. The report also contained the observed source IP `192.0.2.15`, which is outside the six reference labels. It reported both source and destination transport endpoints. The comparison maps the runtime Wazuh manager scope to the fixture registration label using the canonical expectation's source instance and agent ID.

| Acceptance check | Observed result |
|---|---|
| Exact scope reuse | Observations with the same manager, agent and ProcessGuid reused the process entity. |
| Different source or host scopes | Repeated agent IDs and ProcessGuids remained independent across different managers or agents. |
| Shared IP and account names | Different host and account identities remained separate. The report listed shared IPs, same names and name-only observations for review. |
| Scenario URL | A unique scoped email matched the scenario link. Missing or ambiguous matches were reported for review. |
| Source evidence | Altering captured bytes blocked resolution of the affected event and produced an evidence review item. |

Twenty PostgreSQL integration tests and the contract validator passed. The [CLI entity resolution walkthrough](../README.md#通过-cli-解析实体) reproduces the reference report.

## Task 08 evidence graph (D07)

The complete Task 02 case produced seven graph nodes and matched all seven labeled relations, including direction, basis, attributes and annotated evidence references. All seven confirmed edges had verified evidence coverage. The eight edge-to-evidence links resolved to the five original source events and the original scenario file.

| Acceptance check | Observed result |
|---|---|
| Persist and reload | PostgreSQL migration `0006` created the snapshot, node, edge and evidence tables. Reloading returned the saved snapshot. Rebuilding the identical result reused its identifier. |
| Explicit relationships | Observed access used the PSL access record and a versioned scenario-link derivation. Human-click, execution-causality and DNS-resolution edges were absent from the complete case. |
| Partial or altered evidence | Single-source input reported coverage gaps. Altering a stored process event removed its dependent process-creation edge from the rebuilt result and recorded the missing evidence. |
| Scoped identity | The shared-IP fixture retained separate host and process identities. Ambiguous scenario host bindings remained unresolved. |

Twenty-three PostgreSQL integration tests and the contract validator passed. The [CLI graph walkthrough](../README.md#通过-cli-生成证据图谱) reproduces the snapshot and evidence exports.

## Task 09 read-only investigation API (D09)

The reference case can be followed from the case list to its saved graph and timeline. All seven confirmed edges resolve to scoped evidence details. Verified downloads matched the five original event lines and the original scenario byte-for-byte.

| Acceptance check | Observed result |
|---|---|
| Case and timeline pages | Empty pages returned `200` with empty items. Pagination retained UTC order through nanosecond differences. |
| IDs and scope | Malformed parameters returned `422`. Unknown snapshots and evidence outside the selected batches returned `404`. |
| Evidence without a graph edge | Lifecycle timeline events could still be traced and downloaded within the case. |
| Integrity failure | Changed event and scenario bytes were flagged in evidence details. The raw endpoint returned `409`. A recomputed event digest still failed comparison against the snapshot digest. |
| Read-only API | The investigation routes exposed GET operations. Write attempts returned `405`. |

Twenty-seven PostgreSQL integration tests and the contract validator passed. The [API walkthrough](../README.md#使用只读调查-api) gives the commands.

[psl-export]: https://github.com/ghostfox-cs/SentinelFlow/blob/dd51887360cd5bc308384c278675902326ea32c318a632da6db90175a32138a1/fixtures/psl/task03-g1/psl.jsonl
[terminal-export]: https://github.com/ghostfox-cs/SentinelFlow/blob/dd51887360cd5bc308384c278675902326ea32c318a632da6db90175a32138a1/fixtures/psl/task03-g1/terminal.jsonl
[import-manifests]: https://github.com/ghostfox-cs/SentinelFlow/blob/dd51887360cd5bc308384c278675902326ea32c318a632da6db90175a32138a1/fixtures/imports/task04/manifests.json
