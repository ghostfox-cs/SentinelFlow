# PSL-to-Canonical Event Mapping

The PSL schema describes producer events. Core services consume Canonical Events. The connector performs an explicit mapping and preserves the original PSL event as the raw payload.

| PSL event | Canonical event type | Category | Outcome | Notes |
|---|---|---|---|---|
| `campaign.created` | `email.campaign_created` | `email` | `not_applicable` | Simulation lifecycle event |
| `campaign.started` | `email.campaign_started` | `email` | `not_applicable` | Simulation lifecycle event |
| `campaign.ended` | `email.campaign_ended` | `email` | `not_applicable` | Simulation lifecycle event |
| `email.submitted` | `email.submitted` | `email` | `unknown` | Submission to local/test delivery pipeline; not proof of delivery |
| `smtp.accepted` | `email.delivery_accepted` | `email` | `success` | SMTP sink accepted the message |
| `smtp.rejected` | `email.delivery_rejected` | `email` | `failure` | SMTP sink rejected the message |
| `link.accessed` | `email.link_accessed` | `email` | `unknown` | A request reached the tracking endpoint; not proof of human intent |
| `landing_page.viewed` | `email.landing_page_viewed` | `email` | `unknown` | A page request was observed |
| `recipient.reported` | `email.reported` | `email` | `success` | Report action was recorded |

## Identity mapping

- PSL top-level `event_id` is the immutable source event UUID.
- Canonical `event_id` is a new SentinelFlow-generated UUID.
- PSL `event_id` maps to Canonical `source.source_event_id`.
- `source.source_event_id_quality` is `source_reported` for PSL because the producer supplies the UUID.
- For a source without a native event identifier, the connector may generate a deterministic identifier from a documented stable input tuple and must set `source_event_id_quality` to `collector_generated`. Do not use a random UUID for this fallback; retries must produce the same identifier.

## Other mapping rules

- `source.source_id`, `source.source_type`, and `source.source_instance_id` are copied without loss.
- PSL `occurred_at` maps to canonical `time.event_time`; its quality is `source_reported`.
- Connector `collected_at` and normalizer `normalized_at` are generated at their respective boundaries.
- PSL campaign, participant, message, delivery, interaction, and report identifiers are mapped into canonical attributes/entities using pseudonymous identifiers only.
- Raw tracking tokens, signed tracking URLs, passwords, MFA codes, cookies, and other authentication secrets must never be copied into canonical attributes.
- If a source field cannot be mapped safely, retain it only in access-controlled raw storage and record a normalization warning.
- A `link.accessed` event remains `unknown` unless there is explicit user confirmation; heuristic classification alone cannot prove a human click.
