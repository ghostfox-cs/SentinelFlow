# Offline source import

Task 04 accepts a local UTF-8 JSON Lines file with one object per physical line. The importer handles LF, CRLF and an optional UTF-8 BOM at the start of the file. A rejected row receives an error code and explanation. Other rows in the file continue through validation. A file read error or database error rolls back the batch.

## Source profiles

| Connector | Input format | Required identity and profile |
|---|---|---|
| `ingest-wazuh` | Decoded Wazuh manager alert objects such as entries from `alerts.json` | Outer `id`, offset-bearing `timestamp`, `manager.name`, `agent.id`, and `data.win` Sysmon Operational Event ID 1 or 3 |
| `ingest-psl` | Frozen PSL v1.0.0 JSONL | All fields required by the PSL schema for the event type, including the `event_id` UUID and the source instance |

Both Wazuh event types require Sysmon `utcTime` in `YYYY-MM-DD HH:MM:SS[.fraction]` form, `processGuid`, `processId` and `image`. Event ID 3 also requires a TCP or UDP protocol, source and destination addresses, and both ports. Numeric Sysmon fields can be strings or integers. The manager timestamp and Sysmon occurrence timestamp retain their original representations. See [Wazuh alert management](https://documentation.wazuh.com/current/user-manual/manager/alert-management.html), [Wazuh event logging](https://documentation.wazuh.com/current/user-manual/manager/event-logging.html), and [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#events).

The Wazuh profile handles decoded alert objects. When taking data from a dashboard export, extract the alert objects as JSONL first. The included [Task 02 case](../../fixtures/contracts/cases/awareness-001/README.md) and [Task 03 replay exports](../verification/task03-g1.md) provide synthetic examples.

## Import manifests

| Field | Meaning |
|---|---|
| `batch_id`, `connector`, `input_name`, `imported_at` | Batch identity, source reader, input basename and UTC import time |
| `received`, `accepted`, `rejected` | Physical row count and validation outcomes |
| `records[].line`, `records[].status` | One-based source line and accepted or rejected status |
| `source_event_id`, `source_instance_id`, `source_event_type` | Native source identity on accepted rows. Wazuh uses the alert ID, manager name and Sysmon event ID. PSL uses its UUID, producer instance and event type. |
| `error_code`, `reason` | Diagnosis on rejected rows |

Import exit code `0` means every input row was accepted. Code `1` means the batch was saved with one or more rejections. Code `2` signals a command, file or database error. `import-report` returns an existing manifest successfully even when the import originally exited with code `1`.

Accepted JSON objects are staged for processing. Keep the original source files for exact-byte evidence capture. Task 05 handles normalization, duplicate sources and identity conflicts. Task 06 captures and verifies the original evidence bytes.
