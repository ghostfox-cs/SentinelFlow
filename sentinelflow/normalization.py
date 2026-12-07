"""Map validated source observations to the frozen canonical event contract."""

import json
import re
from datetime import UTC, datetime
from hashlib import sha256
from ipaddress import ip_address
from ntpath import basename
from uuid import NAMESPACE_URL, UUID, uuid5

from sentinelflow.botsv3 import normalize_botsv3
from sentinelflow.connectors import RejectedRow, SourceIdentity
from sentinelflow.contracts import ContractError, validate_event
from sentinelflow.lanl import CONNECTOR as LANL_CONNECTOR
from sentinelflow.serialization import timestamp

PSL_EVENTS = {
    "campaign.created": ("email.campaign_created", "create", "not_applicable"),
    "campaign.started": ("email.campaign_started", "start", "not_applicable"),
    "campaign.ended": ("email.campaign_ended", "end", "not_applicable"),
    "email.submitted": ("email.submitted", "submit", "unknown"),
    "smtp.accepted": ("email.delivery_accepted", "delivery_accept", "success"),
    "smtp.rejected": ("email.delivery_rejected", "delivery_reject", "failure"),
    "link.accessed": ("email.link_accessed", "link_access", "unknown"),
    "landing_page.viewed": ("email.landing_page_viewed", "page_view", "unknown"),
    "recipient.reported": ("email.reported", "report", "success"),
}
PSL_ATTRIBUTES = {
    "campaign": ("campaign_id",),
    "message": ("message_id",),
    "recipient": ("recipient_id",),
    "delivery": ("smtp_status", "smtp_response_code"),
    "interaction": ("tracking_token_id", "access_classification", "classification_method"),
    "report": ("report_channel",),
}
FRACTION = re.compile(r"\.([0-9]+)")


def _utc(value: str, *, sysmon: bool = False) -> str:
    try:
        parsed = datetime.fromisoformat(value.upper())
        if sysmon:
            parsed = parsed.replace(tzinfo=UTC)
        elif parsed.utcoffset() is None:
            raise ValueError("missing UTC offset")
        seconds = timestamp(parsed.replace(microsecond=0))
    except (ValueError, OverflowError) as error:
        raise RejectedRow("invalid_event_time", "Occurrence time cannot be represented in UTC") from error
    fraction = FRACTION.search(value)
    digits = fraction[1].rstrip("0") if fraction else ""
    return f"{seconds[:-1]}.{digits}Z" if digits else seconds


def _unsigned(value: int | str) -> int:
    return int(str(value).lstrip("0") or "0")


def _psl(record: dict) -> tuple[dict, str]:
    event_type, action, outcome = PSL_EVENTS[record["event_type"]]
    attributes = {
        key: record[section][key]
        for section, keys in PSL_ATTRIBUTES.items()
        if section in record
        for key in keys
        if key in record[section]
    }
    return {
        "event_kind": "simulation",
        "event_category": "email",
        "event_type": event_type,
        "event_action": action,
        "event_outcome": outcome,
        "attributes": attributes,
    }, _utc(record["occurred_at"])


def _wazuh(record: dict, native_type: str) -> tuple[dict, str]:
    data = record["data"]["win"]["eventdata"]
    attributes = {
        "agent_id": record["agent"]["id"],
        "process_guid": str(UUID(data["processGuid"].strip("{}"))),
        "process_id": _unsigned(data["processId"]),
        "process_name": basename(data["image"]),
        "sysmon_event_id": int(native_type),
    }
    mapping = {
        "event_kind": "telemetry",
        "event_category": "process",
        "event_type": "process.created",
        "event_action": "process_start",
        "event_outcome": "success",
        "attributes": attributes,
    }
    if native_type == "3":
        mapping.update(
            event_category="network", event_type="network.connection",
            event_action="network_connect", event_outcome="unknown",
        )
        attributes["protocol"] = data["protocol"].lower()
        for side in ("source", "destination"):
            attributes[f"{side}_ip"] = str(ip_address(data[f"{side}Ip"]))
            attributes[f"{side}_port"] = _unsigned(data[f"{side}Port"])
        initiated = str(data.get("initiated", "")).lower()
        if initiated in {"true", "false"}:
            attributes["initiated"] = initiated == "true"
    return mapping, _utc(data["utcTime"], sysmon=True)


def _otrf_sysmon(record: dict, native_type: str) -> tuple[dict, str]:
    attributes = {
        "agent_id": record["Hostname"],
        "process_guid": str(UUID(record["ProcessGuid"].strip("{}"))),
        "process_id": _unsigned(record["ProcessId"]),
        "process_name": basename(record["Image"]),
        "image": record["Image"][:1024],
        "sysmon_event_id": int(native_type),
    }
    if isinstance(record.get("CommandLine"), str) and record["CommandLine"].strip():
        attributes["command_line"] = record["CommandLine"][:2048]
    mapping = {
        "event_kind": "telemetry",
        "event_category": "process",
        "event_type": "process.created",
        "event_action": "process_start",
        "event_outcome": "success",
        "attributes": attributes,
    }
    if native_type == "3":
        mapping.update(
            event_category="network", event_type="network.connection",
            event_action="network_connect", event_outcome="unknown",
        )
        attributes["protocol"] = record["Protocol"].lower()
        for side, prefix in (("source", "Source"), ("destination", "Destination")):
            attributes[f"{side}_ip"] = str(ip_address(record[f"{prefix}Ip"]))
            attributes[f"{side}_port"] = _unsigned(record[f"{prefix}Port"])
        initiated = str(record.get("Initiated", "")).lower()
        if initiated in {"true", "false"}:
            attributes["initiated"] = initiated == "true"
    return mapping, _utc(record["UtcTime"], sysmon=True)


def _network_sensor(record: dict) -> tuple[dict, str]:
    attributes = {key: record[key] for key in ("protocol", "signature_id", "confidence", "verdict")}
    for side in ("source", "destination"):
        attributes[f"{side}_ip"] = str(ip_address(record[f"{side}_ip"]))
        attributes[f"{side}_port"] = _unsigned(record[f"{side}_port"])
    return {
        "event_kind": "telemetry",
        "event_category": "alert",
        "event_type": "network.alert",
        "event_action": "network_detection",
        "event_outcome": "unknown",
        "attributes": attributes,
    }, _utc(record["occurred_at"])


def source_event_uuid(
    connector: str, identity: SourceIdentity, record: dict, binding: dict | None = None,
) -> UUID:
    source_id = record["source"]["source_id"] if connector == "psl" else identity.instance_id
    native_id = str(UUID(identity.event_id)) if connector == "psl" else identity.event_id
    if binding and not binding["legacy_identity_key"]:
        key = [connector, binding["registration_id"], binding["instance_id"], native_id]
        return uuid5(NAMESPACE_URL, "sentinelflow:registered-canonical:v1:" + json.dumps(key, ensure_ascii=True))
    key = [connector, source_id, identity.instance_id, native_id]
    return uuid5(NAMESPACE_URL, "sentinelflow:canonical:v1:" + json.dumps(key, ensure_ascii=True))


def normalize_event(
    connector: str, record: dict, identity: SourceIdentity, event_id: UUID,
    batch_id: UUID, line_number: int, raw: bytes, collected_at: datetime,
) -> dict:
    warnings = []
    if connector == "psl":
        fields, occurred_at = _psl(record)
        source = {**record["source"], "source_name": "Phishing Simulation Lab"}
    elif connector == "otrf_sysmon":
        fields, occurred_at = _otrf_sysmon(record, identity.event_type)
        source = {
            "source_id": identity.instance_id,
            "source_type": "sysmon",
            "source_name": f"OTRF Sysmon ({identity.instance_id})",
            "source_instance_id": identity.instance_id,
        }
    elif connector == "botsv3":
        fields, warnings = normalize_botsv3(record)
        occurred_at = _utc(record["occurred_at"])
        source = {
            "source_id": identity.instance_id,
            "source_type": "siem" if fields["event_category"] == "email" else "endpoint_agent",
            "source_name": "Splunk BOTS v3",
            "source_instance_id": identity.instance_id,
        }
    elif connector == LANL_CONNECTOR:
        fields = {
            "event_kind": "telemetry", "event_category": "authentication", "event_type": identity.event_type,
            "event_action": "authentication_observed",
            "event_outcome": "success" if record["outcome"] == "Success" else "failure",
            "attributes": {key: value for key, value in record.items() if key != "outcome"},
        }
        occurred_at = None
        source = {"source_id": identity.instance_id, "source_type": "identity_provider",
                  "source_name": "LANL Cyber1 Authentication", "source_instance_id": identity.instance_id}
    elif connector == "network_sensor":
        fields, occurred_at = _network_sensor(record)
        source = {
            "source_id": identity.instance_id,
            "source_type": "network_sensor",
            "source_name": identity.instance_id,
            "source_instance_id": identity.instance_id,
        }
    else:
        fields, occurred_at = _wazuh(record, identity.event_type)
        source = {
            "source_id": identity.instance_id,
            "source_type": "wazuh",
            "source_name": identity.instance_id,
            "source_instance_id": identity.instance_id,
        }

    raw_id = f"{batch_id}:{line_number}"
    event = {
        "schema_version": "1.0.0",
        "event_id": str(event_id),
        **fields,
        "source": {
            **source,
            "source_event_id": identity.event_id,
            "source_event_id_quality": "collector_generated" if connector in {"botsv3", LANL_CONNECTOR} else "source_reported",
        },
        "time": {
            "event_time": occurred_at,
            "event_time_quality": "unknown" if occurred_at is None else "source_reported",
            "collected_at": timestamp(collected_at),
            "normalized_at": timestamp(datetime.now(UTC)),
        },
        "normalization": {
            "normalizer_name": f"sentinelflow-{connector}",
            "normalizer_version": "1.0.0",
            "normalization_status": "complete",
            "warnings": warnings,
        },
        "raw_event": {
            "raw_event_id": raw_id,
            "storage_ref": f"import://{batch_id}/{line_number}",
            "payload_sha256": sha256(raw).hexdigest(),
            "media_type": "application/json",
            "encoding": "utf-8",
        },
        "entities": [],
        "evidence_refs": [raw_id],
    }
    try:
        validate_event("canonical", event)
    except ContractError as error:
        raise RejectedRow("invalid_canonical_event", str(error)) from error
    return event
