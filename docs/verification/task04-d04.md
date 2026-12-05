# Task 04 D04 verification

D04 passed on PostgreSQL 16.2 using the local CLI. Alembic upgraded an existing Task 03 database from revision `0002` to `0003`. The previously captured Task 03 activity and its two terminal replay records remained queryable. Alembic reported that the resulting schema matched the models.

| Import | Received | Accepted | Rejected |
|---|---:|---:|---:|
| Task 02 Wazuh reference | 2 | 2 | 0 |
| Task 02 PSL reference | 3 | 3 | 0 |
| Task 03 terminal download | 2 | 2 | 0 |
| Task 03 PSL download | 5 | 5 | 0 |
| Wazuh with malformed JSON on line 2 | 3 | 2 | 1 |

The mixed file used the two Wazuh reference rows with malformed JSON inserted between them. Line 2 returned `invalid_json` with the reason “Malformed JSON at column 1”. The following Wazuh network event was accepted. The CLI reloaded each batch with `import-report` and returned the same manifest. See the [captured import manifests](../../fixtures/imports/task04/manifests.json).

The complete test run passed eight tests, including the four Task 03 tests. The new tests verify both source profiles, actual lab exports, missing fields, unsupported Sysmon events, invalid ports and timestamps, malformed JSON, and transaction rollback after an interrupted read. The contract validator passed all 20 original fixtures and the five linked Canonical Event expectations.

The Wazuh acceptance scope uses local synthetic Sysmon Event ID 1 and 3 samples. The Windows Docker Compose run remains to be verified on the target machine.
