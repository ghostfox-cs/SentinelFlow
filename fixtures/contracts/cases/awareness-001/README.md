# Task 02 reference case

The hand-authored case uses fixture version 1.0.0. Three PSL events cover submission, an unclassified link access observation, and a report. Two synthetic Wazuh alert records cover Sysmon Event ID 1 (process creation) and Event ID 3 (network connection).

| File | Contents |
|---|---|
| `psl.jsonl` | Source events in the frozen PSL v1.0.0 format |
| `wazuh.jsonl` | Synthetic alert records modeled on Wazuh manager JSON alerts and Windows EventChannel data |
| `scenario.json` | Evidence supplied by the synthetic lab configuration for the participant assignment and message link |
| `canonical.jsonl` | Hand-authored Canonical Event v1.0.0 expectations with raw references and SHA-256 values |
| `expected.json` | Six manually labeled entities, seven supported relationships, and unsupported relationship examples |

Each event's SHA-256 is computed over the exact UTF-8 source line excluding the LF or CRLF delimiter. References such as `wazuh.jsonl:2` use 1-based line numbers. The case ID is fixture metadata for future case assignment. The Canonical Events carry source metadata and evidence references under the frozen contract.

The fixture uses the outer Wazuh alert `id` for source identity and Sysmon `utcTime` for occurrence. The offset-bearing manager `timestamp` remains in the raw alert. For the shape and event semantics, see [Wazuh alert management](https://documentation.wazuh.com/current/user-manual/manager/alert-management.html), [Wazuh event logging](https://documentation.wazuh.com/current/user-manual/manager/event-logging.html), and [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#events).

The lab configuration records the participant assignment and the inert training URL. The opaque link reference in the PSL event matches the configured URL. Its access classification is `unknown`. The case contains separate evidence for the process and network events. Human click attribution, causal execution, and DNS resolution remain unverified.

Run `python scripts/validate_contracts.py` to validate the original contract fixtures and the linked case. The assertion that runtime imports reproduce the golden Canonical Events belongs to the connector work.

The Task 03 lab uses these source rows as its replay reference. Its [G1 record](../../../../docs/verification/task03-g1.md) contains the activity-specific exports captured from the running service.
