# Data contracts

The [Canonical Event](../schemas/v1/canonical-event.schema.json) and [Phishing Simulation Lab Event](../schemas/v1/phishing-simulation-event.schema.json) v1.0.0 schemas are the frozen Phase 1 baseline. The lab and PSL importer use the producer schema. The canonical schema defines the normalized interface for core modules.

## Identity and timestamps

- SentinelFlow generates the canonical `event_id`. PSL supplies an immutable producer UUID in `event_id`, which maps to `source.source_event_id` with quality `source_reported`. Sources without native IDs need a deterministic fallback based on documented stable inputs and quality `collector_generated`.
- `event_time` is the best available occurrence time. Its quality is `source_reported`, `collector_observed`, `derived` or `unknown`. It is null exactly when its quality is `unknown`.
- `collected_at` captures receipt or retrieval. `normalized_at` captures creation of the normalized record. PSL `emitted_at` captures serialization or emission. Keep collection time separate from occurrence time and use RFC 3339 date-times with explicit offsets. UTC `Z` is preferred.

## PSL-to-canonical mapping

| PSL event | Canonical event type | Category | Outcome |
|---|---|---|---|
| `campaign.created` | `email.campaign_created` | `email` | `not_applicable` |
| `campaign.started` | `email.campaign_started` | `email` | `not_applicable` |
| `campaign.ended` | `email.campaign_ended` | `email` | `not_applicable` |
| `email.submitted` | `email.submitted` | `email` | `unknown` |
| `smtp.accepted` | `email.delivery_accepted` | `email` | `success` |
| `smtp.rejected` | `email.delivery_rejected` | `email` | `failure` |
| `link.accessed` | `email.link_accessed` | `email` | `unknown` |
| `landing_page.viewed` | `email.landing_page_viewed` | `email` | `unknown` |
| `recipient.reported` | `email.reported` | `email` | `success` |

Copy the source ID, type and instance ID. Map PSL `occurred_at` to canonical `time.event_time` with quality `source_reported`. Use pseudonymous campaign, participant, message, delivery, interaction and report identifiers. Normalize only fields safe for the canonical envelope. Keep other fields in access-controlled raw storage and record a warning.

Submission is an observation of handoff to the test inbox or sink. When present, SMTP acceptance codes are 2xx and rejection codes are 4xx or 5xx. Link access records a request, which can come from a scanner, preview service or browser. Keep its classification `unknown` unless the user explicitly confirms the interaction. Store opaque link references and exclude raw tokens and authentication material.

## Evidence and relationships

- Raw event metadata includes immutable captured bytes, source identity and quality, collection time, media type, encoding, storage reference and a SHA-256 digest. Canonical events reference the raw event.
- Evidence records carry an ID, source event identity and quality, raw reference and digest, collection method and time, occurrence time and quality, integrity result and time, audit metadata, and sensitivity and retention classifications.
- Graph edges carry an ID, source and target nodes, relation type and basis, evidence IDs or a derivation, creation time, optional validity interval, verification status and audit metadata.

| Basis | Minimum requirement |
|---|---|
| `direct_observation` | Evidence explicitly recording the relationship or action |
| `derived` | Documented method and version with all input evidence IDs |
| `temporal_association` | An explicit proximity window and source references |

Verification uses `supported`, `contradicted`, `unknown` or `not_assessed`. A future probability score requires a documented calibration method and population. Shared identifiers and temporal proximity alone leave identity and causality unresolved. Negative findings require a search scope, time window, source and coverage assessment.

SHA-256 can detect changes after capture when storage and digests are protected. Source authentication, clock synchronization, access controls, audit logs and chain of custody establish separate assurances.

## Offline source import

Task 04 accepts UTF-8 JSON Lines with one object per physical line, LF or CRLF delimiters and an optional initial BOM. A rejected line gets an error code and explanation, and processing continues. File read or database errors roll back the batch.

| Command | Required input |
|---|---|
| `ingest-wazuh` | Decoded Wazuh manager alerts with outer `id`, offset-bearing `timestamp`, `manager.name`, `agent.id` and `data.win` Sysmon Operational Event ID 1 or 3 |
| `ingest-psl` | PSL v1.0.0 events containing the schema-required fields, including the event UUID and source instance |

Wazuh Event IDs 1 and 3 require Sysmon `utcTime` in `YYYY-MM-DD HH:MM:SS[.fraction]` form, `processGuid`, `processId` and `image`. Event ID 3 also requires a TCP or UDP protocol, source and destination addresses, and both ports. Numeric Sysmon fields accept strings or integers. Both the manager and Sysmon timestamps retain their original representations. Extract the decoded alert objects when starting from a dashboard export. See [Wazuh alert management](https://documentation.wazuh.com/current/user-manual/manager/alert-management.html) and [Microsoft Sysmon events](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#events).

| Manifest fields | Meaning |
|---|---|
| `batch_id`, `connector`, `input_name`, `imported_at` | Batch identity, source reader, input basename and UTC import time |
| `received`, `accepted`, `rejected` | Physical row count and validation outcomes |
| `records[].line`, `records[].status` | One-based line number and outcome |
| `source_event_id`, `source_instance_id`, `source_event_type` | Accepted row identity. Wazuh uses alert ID, manager name and Sysmon event ID. PSL uses event UUID, source instance and event type. |
| `error_code`, `reason` | Diagnosis for a rejected row |

Exit code `0` means all rows were accepted, `1` means a saved batch contains rejections, and `2` means a command, file or database error. `import-report` can load any saved batch, including one originally returned with code `1`. Keep original files for later exact-byte capture.

## Versioning

| Change | Version |
|---|---|
| Documentation or clarification that preserves validation and semantics | PATCH |
| Backward-compatible optional fields | MINOR |
| Removed or renamed fields, newly required fields, narrower values, or changes to types, identity, time or provenance semantics | MAJOR |

Producers declare `schema_version`. Consumers validate known versions explicitly. Review new enum values against strict consumers and document replacements, overlap, affected components and a migration path before deprecation. Store major-version schemas under `schemas/v<major>/`.

Flexible attributes and extensions use lowercase object keys and reject common secret-like keys recursively. Data minimization, scanning and redaction also apply to values and source payloads.

## Validation

```bash
python -m pip install -r requirements-contracts.txt
python scripts/validate_contracts.py
```

CI uses the same validator. It checks the Draft 2020-12 meta-schema, date-time and UUID formats, and both valid and invalid fixtures. Files with a `canonical__` prefix use the Canonical Event schema and files with a `phishing__` prefix use the PSL schema. Fixture checks cover occurrence time, native identity, secret-like keys, pseudonymization, delivery status and interaction classification. Future normalization and graph checks must verify source references, relationship provenance and that temporal associations preserve their basis.

## Task 02 reference case

The [awareness-001 case](../fixtures/contracts/cases/awareness-001/) is shared by the validator and lab replay. The source rows are synthetic.

| File | Contents |
|---|---|
| `psl.jsonl` | One synthetic submission, one unclassified link access and one report |
| `wazuh.jsonl` | Sysmon Event ID 1 (process creation) and Event ID 3 (network connection) |
| `scenario.json` | Synthetic lab assignment and message link evidence |
| `canonical.jsonl` | Hand-authored normalized events with raw references and digests |
| `expected.json` | Six labeled entities, seven supported relationships and examples of unsupported relationships |

The validator checks exact UTF-8 source-line SHA-256 values excluding the delimiter, one-based line references, source identities and annotation references. The case uses the outer Wazuh alert ID and Sysmon occurrence time, with the manager timestamp retained in the source alert. The access classification is `unknown`. Human attribution, causal execution and DNS resolution remain unverified. See the [verification record](verification.md) for the runtime replay and import results.
