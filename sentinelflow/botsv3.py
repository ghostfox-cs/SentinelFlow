"""Validate and normalize allowlisted BOTS v3 telemetry projections."""

import re
from datetime import UTC, datetime

from sentinelflow.connectors import ALERT_TIME, RejectedRow, SourceIdentity

MAIL = "ms:o365:reporting:messagetrace"
SMTP = "stream:smtp"
SYSMON = "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
EVENT_TYPES = {
    "smtp_transaction": ("email", "email.smtp_transaction_observed", "smtp_transaction"),
    "mail_trace": ("email", "email.trace_observed", "mail_trace"),
    "1": ("process", "process.created", "process_start"),
    "3": ("network", "network.flow_observed", "observe_flow"),
    "11": ("file", "file.created", "file_create"),
}
EVENT_SOURCES = {"mail_trace": MAIL, "smtp_transaction": SMTP, "1": SYSMON, "3": SYSMON, "11": SYSMON}
MAIL_STATUSES = {"delivered", "quarantined", "failed", "expanded", "filteredasspam", "pending"}
SHA256 = re.compile(r"[a-f0-9]{64}")
TOKEN = re.compile(r"[a-z]+-[a-f0-9]{32}")
NAME = re.compile(r"[a-z0-9_.-]{1,128}")
DATA_FIELDS = {
    "smtp_transaction": {"message_id", "response_code"},
    "mail_trace": {"message_id", "recipient_id", "status"},
    "1": {"host_id", "process_id", "process_name"},
    "3": {"host_id", "process_id", "process_name", "peer_id", "protocol", "destination_port"},
    "11": {"host_id", "process_id", "process_name", "file_id", "file_extension"},
}
BASE_FIELDS = {"event_id", "producer_id", "sourcetype", "native_type", "occurred_at", "splunk_time", "raw_sha256", "data"}


def _time(value: object) -> datetime:
    if not isinstance(value, str) or not ALERT_TIME.fullmatch(value):
        raise ValueError("Expected timestamp with explicit UTC offset")
    return datetime.fromisoformat(value).astimezone(UTC)


def _matches(pattern: re.Pattern, value: object) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _in(value: object, options) -> bool:
    return isinstance(value, str) and value in options


def validate_botsv3(record: dict) -> SourceIdentity:
    native = record.get("native_type")
    if not _in(native, EVENT_TYPES):
        raise RejectedRow("unsupported_botsv3_event", "Expected a mail trace, SMTP message transaction or Sysmon event 1, 3 or 11")
    try:
        if record.keys() != BASE_FIELDS or not all(
            _matches(SHA256, record[key]) for key in ("event_id", "raw_sha256")
        ):
            raise ValueError("Invalid projection fields or source digests")
        source = EVENT_SOURCES[native]
        producer = record["producer_id"]
        if record["sourcetype"] != source or not _matches(TOKEN, producer) or not producer.startswith("producer-"):
            raise ValueError("Source type and producer must match the event")
        _time(record["occurred_at"])
        _time(record["splunk_time"])
        data = record["data"]
        if not isinstance(data, dict) or data.keys() != DATA_FIELDS[native]:
            raise ValueError("Invalid fields for event type")
        for key in data.keys() & {"message_id", "recipient_id", "host_id", "process_id", "file_id", "peer_id"}:
            if not _matches(TOKEN, data[key]) or not data[key].startswith(key.removesuffix("_id") + "-"):
                raise ValueError(f"Invalid pseudonym field: {key}")
        for key in data.keys() & {"process_name", "file_extension"}:
            if not _matches(NAME, data[key]):
                raise ValueError(f"Invalid normalized field: {key}")
        if native == "mail_trace" and not _in(data["status"], MAIL_STATUSES):
            raise ValueError("Unsupported mail trace status")
        if native == "smtp_transaction" and (
            type(data["response_code"]) is not int or not 200 <= data["response_code"] <= 599
        ):
            raise ValueError("Invalid SMTP response code")
        if native == "3" and (
            not _in(data["protocol"], {"tcp", "udp"})
            or type(data["destination_port"]) is not int or not 0 <= data["destination_port"] <= 65535
        ):
            raise ValueError("Invalid connection transport")
    except (ValueError, OverflowError) as error:
        raise RejectedRow("invalid_botsv3_event", str(error)) from error
    return SourceIdentity(record["event_id"], producer, native)


def normalize_botsv3(record: dict) -> tuple[dict, list[str]]:
    category, event_type, action = EVENT_TYPES[record["native_type"]]
    warnings = []
    if abs((_time(record["splunk_time"]) - _time(record["occurred_at"])).total_seconds()) > 300:
        warnings.append("producer_and_splunk_times_differ_over_300s")
    return {
        "event_kind": "telemetry",
        "event_category": category,
        "event_type": event_type,
        "event_action": action,
        "event_outcome": "success" if event_type in {"process.created", "file.created"} else "unknown",
        "attributes": {**record["data"], "sourcetype": record["sourcetype"], "splunk_time": record["splunk_time"]},
    }, warnings
