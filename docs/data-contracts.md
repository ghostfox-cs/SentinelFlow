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

Submission is an observation of handoff to the test inbox or sink. When present, SMTP acceptance codes are 2xx and rejection codes are 4xx or 5xx. Link access records a request, which can come from a scanner, preview service or browser. Preserve the producer's validated classification and method together. `unknown / not_assessed` means no assessment took place, while `unknown / heuristic` means a heuristic ran without reaching a conclusion. A heuristic may indicate suspected automation or unverified human interaction. Only explicit user confirmation can yield `human_confirmed`. Store opaque link references and exclude raw tokens and authentication material.

## Evidence and relationships

- Raw event metadata includes immutable captured bytes, source identity and quality, collection time, media type, encoding, storage reference and a SHA-256 digest. Canonical events reference the raw event.
- Evidence records carry an ID, source event identity and quality, raw reference and digest, collection method and time, occurrence time and quality, integrity result and time, audit metadata, and sensitivity and retention classifications.
- Graph edges carry an ID, source and target nodes, relation type and basis, evidence IDs or a derivation, creation time, optional validity interval, verification status and audit metadata.

| Basis | Minimum requirement |
|---|---|
| `direct_observation` | Evidence explicitly recording the relationship or action |
| `derived` | Documented method and version with all input evidence IDs |

Verification uses `supported`, `contradicted`, `unknown` or `not_assessed`. A future probability score requires a documented calibration method and population. Shared identifiers and temporal proximity alone leave identity and causality unresolved. Negative findings require a search scope, time window, source and coverage assessment.

SHA-256 can detect changes after capture when storage and digests are protected. Source authentication, clock synchronization, access controls, audit logs and chain of custody establish separate assurances.

## Offline source import

The offline CLI accepts UTF-8 JSON Lines with one object per physical line, LF or CRLF delimiters and an optional initial BOM. A rejected line gets an error code and explanation, and processing continues. File read or database errors roll back the batch.

| Command | Required input |
|---|---|
| `ingest-wazuh` | Decoded Wazuh manager alerts with outer `id`, offset-bearing `timestamp`, `manager.name`, `agent.id` and `data.win` Sysmon Operational Event ID 1 or 3 |
| `ingest-psl` | PSL v1.0.0 events containing the schema-required fields, including the event UUID and source instance |

Wazuh Event IDs 1 and 3 require Sysmon `utcTime` in `YYYY-MM-DD HH:MM:SS[.fraction]` form, `processGuid`, `processId` and `image`. Event ID 3 also requires a TCP or UDP protocol, source and destination addresses, and both ports. Numeric Sysmon fields accept strings or integers. Both the manager and Sysmon timestamps retain their original representations. Extract the decoded alert objects when starting from a dashboard export. See [Wazuh alert management](https://documentation.wazuh.com/current/user-manual/manager/alert-management.html) and [Microsoft Sysmon events](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#events).

| Manifest fields | Meaning |
|---|---|
| `batch_id`, `connector`, `input_name`, `imported_at` | Batch identity, source reader, input basename and UTC import time |
| `received`, `accepted`, `duplicate`, `conflict`, `rejected` | Physical row count and counts by final outcome |
| `records[].line`, `records[].status` | One-based line number and outcome |
| `source_event_id`, `source_instance_id`, `source_event_type` | Identity fields for source-valid rows. Wazuh uses alert ID, manager name and Sysmon event ID. PSL uses event UUID, source instance and event type. |
| `canonical_event_id` | New event ID for an accepted row or existing event ID for a duplicate or conflict |
| `error_code`, `reason` | Diagnosis for a rejection or conflict |

The CLI returns `0` for a saved batch containing only accepted or duplicate rows, `1` for a saved batch with rejections or conflicts, and `2` for a command, file or database error. `import-report` reads any saved batch. `export-canonical` emits the events first accepted in that batch, in source line order.

## Canonical normalization and identity

- Wazuh Sysmon Event ID 1 maps to `process.created` and Event ID 3 maps to `network.connection`. The Sysmon `utcTime` gives the occurrence time. PSL uses `occurred_at`. Both produce UTC RFC 3339 timestamps and preserve fractional precision. The original timestamps remain in the source row.
- The stable identity combines the connector, source registration ID, source instance ID and native event ID. The offline Wazuh adapter uses the manager name for registration and instance. PSL supplies both IDs, and its UUID is normalized for identity comparison. Canonical event IDs are derived from that identity.
- The first valid observation creates a canonical event. Its decoded JSON fingerprint is insensitive to key order, whitespace, BOM and line endings. A later row with the same identity and fingerprint is a duplicate. A differing fingerprint produces `source_identity_conflict` and preserves the original canonical record and the conflicting input.
- Each new event points to its first import row. The SHA-256 covers the exact source bytes excluding the LF or CRLF delimiter and includes a BOM when present. The source row and canonical event commit together. Canonical `evidence_refs` includes the source evidence ID.
- Batches from revision `0003` remain readable. Re-import their original files to generate canonical events with exact source references. Rows originally staged under `0003` have no stored source bytes or canonical ID.

## Raw evidence verification

The evidence ID `<batch_id>:<line>` identifies the first accepted source row for a canonical event. The stored reference `import://<batch_id>/<line>` resolves through the batch and physical line recorded in PostgreSQL. The batch manifest also identifies the source connector, input basename, import time and native event identity. Migration `0005` adds evidence IDs to canonical events from Task 05 using their retained source rows.

`evidence-manifest` reports source coverage as `linked / canonical_events`. A linked origin has its captured bytes, recorded digest, canonical event ID and source identity. A batch without canonical events has `null` coverage. A duplicate or conflicting input remains in its own import manifest, and its canonical event resolves to the first accepted row.

`verify-evidence` checks the link and recomputes SHA-256 over stored bytes. With `--file`, it also hashes the supplied file at the same physical lines. It checks the selected evidence rows from both sources, using the same LF and CRLF delimiter handling as ingestion and retaining any BOM. The result gives the expected and observed digests and reports mismatches, missing lines or invalid references.

Each completed check persists a separate report with a verification ID, UTC timestamp, batch, outcome, and per-line details. These remain queryable with `evidence-report`, including failed checks. `export-evidence` checks the selected event against stored evidence and returns the original line bytes after a match.

## Scoped entity resolution

`resolve-entities` reads canonical events first accepted in the selected batches. It verifies each original source row before using that event and reports unavailable evidence for review. The report is computed on demand from the selected batches.

| Entity | Stable key within its scope |
|---|---|
| PSL recipient | Source registration and instance, then pseudonymous recipient ID |
| PSL email | Source registration, instance and campaign, then message ID |
| Windows account | Wazuh manager and agent, then source-provided `userSid` |
| Host | Wazuh manager, then agent ID |
| Process instance | Wazuh manager and agent, then Sysmon ProcessGuid |
| IP observation | Wazuh manager and observing agent, then normalized IP address |
| URL | Scenario case ID, then exact HTTP(S) URL supplied by the scenario |

Source scopes include the source type and tenant when present. Entity and scope IDs use UUIDv5 over the stable scoped keys. Event references carry the entity role, and each entity reports the supporting event and evidence IDs. A transport observation carries the scoped address ID, source or destination role, protocol and port. Its endpoint ID is stable for that address, protocol and port.

With `--scenario`, a URL is recognized when the scenario message ID and opaque link reference match exactly one scoped PSL email across the selected batches. The URL cites the SHA-256 of the scenario bytes. An unmatched or ambiguous lookup produces a review entry. The resolver takes the URL from the local scenario file.

The resolver keeps host and account identities scoped even when they share an address or name. A Windows record with a name and no usable SID produces an unresolved account observation for that event. Matching IPs, matching short account names, and adjacent observations from different source scopes within 60 seconds produce review entries. Temporal review entries list the two source evidence references, elapsed seconds and the 60-second window, with `causality_asserted=false`. Temporal proximity does not produce a graph edge.

## Evidence graph snapshots

`build-graph` resolves entities from the selected batches and saves a graph snapshot with nodes, edges and edge evidence in PostgreSQL. An identical graph result reuses its snapshot ID. Each edge has scoped endpoints, a relationship type, verification status, a basis and evidence references. The snapshot creation time records when those edges were assessed.

| Supported relationship | Rule and required evidence |
|---|---|
| `submitted_to` | PSL submission linking the message and recipient in the original event |
| `reported` | PSL report linking the original recipient and message |
| `started_process` | Sysmon process creation with the observing host and process identity |
| `network_connection_observed` | Sysmon network event with a scoped process and destination address. Protocol and destination port distinguish otherwise identical edges. |
| `references` | Scenario message and URL backed by a unique scoped message-link match |
| `link_access_observed` | Derived from the original PSL access record and matching scenario message and opaque link reference. The edge records the rule version and both evidence IDs. |
| `assigned_to` | Explicit scenario assignment with a uniquely scoped recipient from the matched message and a unique Wazuh host |

For the frozen synthetic case, migration `0013` seeds an audited `assignment_label` alias (`src-wazuh-task02` -> `wazuh-task02` in `local-legacy`) inside `source_aliases`, so no scenario digest is hardcoded in graph logic. Competing exact and alias matches produce an assignment gap. The graph records unresolved scenario links, missing source coverage, unverified original rows and absent process or connection observations as gaps. Shared addresses, names and time proximity are review observations.

Event evidence includes the canonical event ID, source basename, physical line and SHA-256. The scenario evidence includes the file name and digest, and the snapshot retains its original bytes for verified export. `show-graph` reads the saved assessment. Exporting original evidence rechecks the stored bytes against their digest.

## Read-only investigation API

An API case represents a saved graph snapshot. Its UUID selects the exact snapshot. The optional `case_id` is the logical identifier from the scenario file. Case and timeline pages return `items` and `next_offset`. The default limit is 50 and the maximum is 100.

| GET path | Response |
|---|---|
| `/api/v1/cases` | Case snapshots in reverse creation order |
| `/api/v1/cases/{snapshot_id}` | Case metadata, batch IDs, links and evidence gaps |
| `/api/v1/cases/{snapshot_id}/timeline` | Canonical events from the selected batches, ordered by UTC occurrence and event ID. Items include entity IDs, evidence links and verification status at graph build time. |
| `/api/v1/cases/{snapshot_id}/graph` | Saved nodes, edges, gaps and evidence links |
| `/api/v1/cases/{snapshot_id}/evidence/{evidence_ref}` | Source provenance, expected SHA-256 and current integrity status |
| `/api/v1/cases/{snapshot_id}/evidence/{evidence_ref}/raw` | A binary attachment with the original verified bytes |

Graph edge evidence links resolve within that case. Timeline events without an edge retain scoped evidence links to their original source row. A graph reference is verified against the SHA-256 recorded in the snapshot. Case and evidence routes use `404` for missing resources, validation uses `422` for malformed identifiers or invalid pagination, and downloads use `409` for unavailable or unverified bytes. Empty pages return `200` with `items: []`.

## Benchmark Dataset v0.1

The [benchmark directory](../fixtures/benchmark/v0.1/) contains twelve synthetic cases. One is a complete positive, one has partial evidence, and ten exercise negative conditions. `cases.json` specifies source rows, batch order and fixed input variations from the Task 02 raw files. A fixed seed of 7607 determines new synthetic event IDs. `sha256.json` pins the input and annotation files and the byte-exact JSONL batches materialized for each case. `expected.json` records independent labels for canonical events, scoped entities, relations, evidence, rejection codes and review conditions.

Run `python -m sentinelflow.benchmark` with a PostgreSQL connection whose role can create schemas. Each case is migrated and replayed in a new schema. The revision's normal connectors, source verification and graph builder produce the observations. For the integrity case, the runner adjusts a captured byte row in that case's temporary schema to test mismatch handling.

Entity keys combine entity type, native ID and the full identity scope. Relationships are matched by directed endpoint keys and relationship type. The runner separately checks edge basis, rule metadata, attributes and source references. The independently locked `expected-findings.json` labels the full gap and review findings for all twelve cases and corrects the scanner's canonical classification expectation. The original inputs and lock are unchanged. Findings match on category, reason, scoped subjects and exact evidence references, alongside any rule details. The report records missing, unexpected and duplicate findings. It counts TP, FP and FN using observation multiplicity. Precision and recall use TP divided by TP + FP and TP + FN respectively. Aggregate scores sum counts before computing ratios. An empty denominator is reported as `null`. Empty predictions fail the G3 check.

G3 requires entity and relationship Precision of at least 95%, complete reference-case relationship recall, and 100% verified evidence coverage of confirmed edges. The report also checks per-case labels and diagnostics, duplicate identities and source integrity. The altered-source case expects one verification failure while retaining the source link and excluding the affected relationship.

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

CI uses the same validator. It checks the Draft 2020-12 meta-schema, date-time and UUID formats, and both valid and invalid fixtures. Files with a `canonical__` prefix use the Canonical Event schema and files with a `phishing__` prefix use the PSL schema. Fixture checks cover occurrence time, native identity, secret-like keys, pseudonymization, delivery status and interaction classification. Task 05 integration tests verify source references and source-line digests. Future graph checks cover relationship provenance and preservation of each relationship's basis.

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

## Evidence manifest v1.0.0

New rejected rows retain their raw line bytes, SHA-256 and rejection details in the
operator evidence catalog as manifest version 1.1.0. The same JSONL delimiter
rules apply even to invalid UTF-8 and blank lines. Use `evidence-manifest BATCH_ID`
to locate them, `verify-evidence BATCH_ID [--file FILE]` to check them, and
`export-evidence-ref REF` to retrieve verified bytes. They are excluded from
investigation API responses and snapshots. Migration 0011 catalogs older rejected
rows as `legacy_unavailable` with no byte digest. An input read error still rolls
back the batch. Holds, retention and purge apply per rejected line reference.

The catalog uses the physical line reference `<batch UUID>:<line>` and the
content-addressed scenario reference `scenario:sha256:<hex>`. A conflict links
back to the accepted observation. Source bytes exclude only the LF or CRLF
delimiter, retain the initial BOM, and are never reconstructed from JSON.
Scenario references cover the complete original file.

`manifest_sha256` hashes the ASCII domain prefix
`sentinelflow:evidence:1.0.0\n` followed by the manifest JSON. The JSON uses
sorted keys, ASCII escapes, Python's JSON separators, explicit nulls, and one
trailing LF. The manifest excludes policy state and audit data. The independent
`byte_sha256` covers the retained bytes, and the source-only `content_sha256`
identifies equivalent native documents for deduplication and retirement.

Migration 0007 uses the canonical digest for accepted historical observations.
Other retained source observations record their first observed digest in the
migration audit. A staged 0003 row retains its decoded historical payload and
has availability `legacy_unavailable`. That payload cannot serve as byte-exact
evidence. Reimporting an original file creates a new chain for those rows.

Use `evidence-detail REF`, `export-evidence-ref REF`, and `evidence-audit REF`
with the existing CLI. An operator can use
`evidence-lifecycle REF restrict|restore|hold|release|retention|purge --actor OPERATOR --reason REASON`.
Set retention with `--retention-until` and record the independently managed
backup expiration with `--backup-expires-at`. There is no scheduled purge.
Purging a native document also retires its equivalent observations under the
same canonical event. The catalog, canonical derivatives and audit survive.

## Investigation snapshot v1.0.0

Published snapshots contain a frozen graph, an ordered timeline, and an input
manifest binding all selected catalog entries. Timeline positions sort by UTC
whole seconds, fractional digits, then event ID. Unknown times sort last.
`export-snapshot SNAPSHOT_ID` verifies and exports the graph and timeline.
`build-graph ... --supersedes PREVIOUS_SNAPSHOT_ID` records the preceding version.
Canonical events carry a separate SHA-256 over their row identity, source batch
and line, and entire normalized JSON payload. The input is the sorted-key,
ASCII JSON encoding used by `json_line`, including its trailing LF, prefixed
with `sentinelflow:canonical-event:1.0.0` and LF. The hash stored in
`source_payload_sha256` continues to identify source content for deduplication.

Migration 0012 marks old event digests `at_migration`. These attest to the
stored content from migration onward. New event digests are marked `at_ingest`.
`verify-evidence` reports canonical and byte verification separately.
Canonical export rejects a digest mismatch, and new investigations record the
mismatch as a gap and omit the event from the graph and timeline. PostgreSQL
blocks updates, deletes, and truncation of canonical events. Privileged
administrators still control the database and its integrity controls.

Frozen snapshot version 1.1.0 includes a map of selected event IDs to verified
canonical digests in its hashed input manifest. Version 1.0.0 snapshots keep
their original IDs, digests and frozen views.

Snapshots from migration 0006 preserve their IDs and return `legacy_partial`.
Their stored graph remains readable and the compatible timeline uses live rows.

Snapshot content uses the same JSON encoding as the evidence manifest with
the prefix `sentinelflow:snapshot:1.0.0\n`. The digest covers graph fields
and metadata, graph components, position plus timeline item pairs, and edge
reference bindings sorted by edge ID and evidence reference. Timestamps
inside content use explicit UTC strings. Wall-clock creation time and current
evidence availability are independent of the digest. A UUIDv5 using the
URL namespace and `sentinelflow:frozen-investigation:1.0.0:<digest>` identifies
the snapshot. Compose builds can inject the exact code SHA via
`SENTINELFLOW_REVISION`; source checkouts resolve it from Git.

The API exposes `snapshot_status` on case metadata. Evidence detail combines
`at_build` with the live catalog verification. Raw reads authenticate against
the frozen manifest and byte digests in addition to current availability.

## Source identity registry v1.0.0

A registration binds a connector to an environment scope. Its instances
have stable UUIDs. The registration and instance revisions are copied into
each successful observation, the batch, and new snapshot input manifests.
A new instance adds its registration and instance UUIDs to the canonical
event namespace. Entity keys also include those identities and the scope.
A producer alias is unique per connector and scope. Its lookup key hashes
the producer and instance labels after NFC, trimming, and case folding.
Approved alternate labels map only the producer fields before fingerprinting
the native document. Other payload changes remain conflicts.

The local CLI keeps the old event namespace using the exact historical
connector, producer and producer-instance tuple. It records ownership as
pending until an operator establishes environment ownership. Set
`SENTINELFLOW_REQUIRE_SOURCE_REGISTRATION=1` or pass
`--require-registration` for imports requiring explicit assignment to a scope.
Legacy observations that cannot be proved from stored input and the old
event identity remain pending in their original batch.

Use `source-register wazuh SCOPE MANAGER MANAGER --actor OPERATOR --reason APPROVAL`
to register a manager. Use `source-admin INSTANCE alias --producer ALT --producer-instance ALT --actor OPERATOR --reason APPROVAL`
to approve a Wazuh producer alias, `source-admin INSTANCE assignment-alias --assignment-label LABEL --actor OPERATOR --reason APPROVAL`
to approve a scenario assignment label alias, and `source-admin INSTANCE pause|resume|retire --actor OPERATOR --reason APPROVAL`
for status changes. A retired instance and its reserved labels cannot be reused
within that scope. Use `source-audit INSTANCE` for the registration history.
For a registered import pass `ingest-wazuh FILE --source-instance INSTANCE --scope SCOPE`.
Explicit scenario assignments to a registered host also require its registered
`source_instance_id`, in addition to the manager (or an approved `assignment_label` alias) and agent fields.

## Investigation access and audit

Controlled requests send `Authorization: Bearer <account>.<opaque token>`.
The verifier file holds per-account salted SHA-256 verifiers, action grants,
and explicit case/grant scopes. `investigation:read` applies to list, case, graph,
timeline, and evidence metadata. `evidence:raw` additionally permits a verified
original download from the same authorized case. Case scope is applied before
list pagination. Out-of-scope and unknown case reads share the same 404 response.

The single-process fixed window allows each identity 60 queries and 10 raw
requests per minute. Failed authentication is limited separately to 20
requests per direct peer per minute. Responses include no-store, nosniff and
a generated request ID. Rate limits return 429 with Retry-After. A missing or
invalid credential returns 401, a missing action grant returns 403, and
unavailable bytes or integrity failure return 409.

The API verification audit and access audit both commit before raw bytes
are sent. Audit failures return a private 503 response. Access records contain
the account name, action, normalized target, result, timestamp, and request ID.
The deployment disables access logs and only trusts the direct network peer
for anonymous throttling. The operator and API database roles can be separate.

## Independent network corroboration for OTRF endpoints

After migration 0015, a registered `network_sensor` can supply a detector's
observations of network traffic collected independently of the endpoint Sysmon
feed. Register both producers with the same scope and tenant. The sensor
producer and instance labels must match its `sensor_id`. Only register a
sensor as independent when its alerts come from its own network observations.

The connector accepts one alert object per JSONL line. Each line carries the
sensor's event ID, UTC or offset timestamp, signature ID, directional network
five-tuple, verdict and confidence. This example uses synthetic data.

```json
{"event_id":"alert-1","sensor_id":"lab-ids","signature_id":"synthetic-malicious-traffic","occurred_at":"2026-12-05T10:00:04Z","protocol":"tcp","source_ip":"192.0.2.50","source_port":49152,"destination_ip":"198.51.100.20","destination_port":443,"verdict":"malicious","confidence":"high"}
```

Protocols are `tcp` and `udp`. Verdicts are `benign`, `suspicious` and
`malicious`. Confidence is `low`, `medium` or `high`.

```bash
python -m alembic upgrade head
python -m sentinelflow.cli source-register otrf_sysmon lab-scope lab-host.example.invalid lab-host.example.invalid --tenant lab --actor operator --reason "Verified endpoint exporter"
python -m sentinelflow.cli source-register network_sensor lab-scope lab-ids lab-ids --tenant lab --actor operator --reason "Verified independent network detector"
python -m sentinelflow.cli ingest-otrf_sysmon endpoint.jsonl --scope lab-scope --source-instance <endpoint-instance-id>
python -m sentinelflow.cli ingest-network_sensor alerts.jsonl --scope lab-scope --source-instance <sensor-instance-id>
python -m sentinelflow.cli build-graph <endpoint-batch-id> <sensor-batch-id>
python -m sentinelflow.cli investigate <snapshot-id>
```

Only a verified high-confidence malicious alert can corroborate the endpoint.
It must match exactly one Sysmon flow in the same tenant and scope, using
the directional five-tuple and a time difference of at most five seconds.
The flow must originate from an explicitly outbound event and match one
verified start for the same source instance, host and process GUID in the
preceding five minutes. The derived claim cites the process start, the
connection and the sensor alert. The frozen benchmark Scranton slice has
Sysmon events only and retains `needs_verification` with
`independent_corroboration_unobserved`.
