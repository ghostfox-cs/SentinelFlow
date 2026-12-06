"""Validate producer records at the ingestion boundary."""

import re
from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address
from uuid import UUID

from sentinelflow.contracts import ContractError, validate_event

SYSMON_PROVIDER = "Microsoft-Windows-Sysmon"
SYSMON_CHANNEL = f"{SYSMON_PROVIDER}/Operational"
DATE = r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
TIME = r"[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?"
SYSMON_UTC = re.compile(rf"{DATE} {TIME}")
ALERT_TIME = re.compile(rf"{DATE}T{TIME}(?:Z|[+-](?:[01][0-9]|2[0-3]):?[0-5][0-9])")
PROCESS_GUID = re.compile(
    r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
)


@dataclass(frozen=True)
class SourceIdentity:
    event_id: str
    instance_id: str
    event_type: str


class RejectedRow(ValueError):
    def __init__(self, code: str, reason: str):
        super().__init__(reason)
        self.code = code


def validate_psl(record: dict) -> SourceIdentity:
    try:
        validate_event("phishing", record)
    except ContractError as error:
        raise RejectedRow("invalid_psl_event", str(error)) from error
    return SourceIdentity(
        record["event_id"], record["source"]["source_instance_id"], record["event_type"]
    )


def _invalid(path: str, expected: str) -> RejectedRow:
    return RejectedRow("invalid_wazuh_field", f"{path} must be {expected}")


def _field(record: dict, path: str) -> object:
    value = record
    for key in path.split("."):
        if not isinstance(value, dict):
            raise _invalid(path, "a field inside JSON objects")
        if key not in value:
            raise RejectedRow("missing_wazuh_field", f"Missing required field {path}")
        value = value[key]
    return value


def _text(record: dict, path: str, max_length: int | None = None) -> str:
    value = _field(record, path)
    if not isinstance(value, str) or not value.strip():
        raise _invalid(path, "a non-empty string")
    if max_length is not None and len(value) > max_length:
        raise _invalid(path, f"at most {max_length} characters")
    return value


def _check_time(record: dict, path: str, pattern: re.Pattern, expected: str) -> None:
    value = _text(record, path)
    if not pattern.fullmatch(value):
        raise _invalid(path, expected)
    try:
        datetime.fromisoformat(value)
    except ValueError as error:
        raise _invalid(path, expected) from error


def _check_uint(record: dict, path: str, maximum: int) -> None:
    value = _field(record, path)
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        digits = value.lstrip("0") or "0"
        if len(digits) <= len(str(maximum)):
            value = int(digits)
    if type(value) is not int or not 0 <= value <= maximum:
        raise _invalid(path, f"an integer between 0 and {maximum}")


def _check_ip(record: dict, path: str) -> None:
    value = _text(record, path)
    try:
        ip_address(value)
    except ValueError as error:
        raise _invalid(path, "an IPv4 or IPv6 address") from error


def validate_wazuh(record: dict) -> SourceIdentity:
    system = "data.win.system"
    eventdata = "data.win.eventdata"
    event_id = _text(record, "id", 512)
    manager = _text(record, "manager.name", 256)
    _text(record, "agent.id", 256)
    _check_time(record, "timestamp", ALERT_TIME, "a date-time with an explicit UTC offset")

    if (
        _field(record, f"{system}.providerName") != SYSMON_PROVIDER
        or _field(record, f"{system}.channel") != SYSMON_CHANNEL
    ):
        raise RejectedRow("unsupported_wazuh_event", "Expected the Sysmon Operational channel")
    native_type = _field(record, f"{system}.eventID")
    event_type = str(native_type)
    if type(native_type) not in (int, str) or event_type not in {"1", "3"}:
        raise RejectedRow("unsupported_wazuh_event", "Supported Sysmon event IDs are 1 and 3")

    _check_time(record, f"{eventdata}.utcTime", SYSMON_UTC, "a Sysmon UTC date-time")
    guid_path = f"{eventdata}.processGuid"
    guid = _text(record, guid_path)
    if guid.startswith("{") and guid.endswith("}"):
        guid = guid[1:-1]
    if not PROCESS_GUID.fullmatch(guid) or UUID(guid).int == 0:
        raise _invalid(guid_path, "a non-zero process UUID")
    _check_uint(record, f"{eventdata}.processId", 2**32 - 1)
    _text(record, f"{eventdata}.image")

    if event_type == "3":
        protocol_path = f"{eventdata}.protocol"
        if _text(record, protocol_path).lower() not in {"tcp", "udp"}:
            raise _invalid(protocol_path, "TCP or UDP")
        for side in ("source", "destination"):
            _check_ip(record, f"{eventdata}.{side}Ip")
            _check_uint(record, f"{eventdata}.{side}Port", 65535)
    return SourceIdentity(event_id, manager, event_type)


def validate_otrf_sysmon(record: dict) -> SourceIdentity:
    """Validate real-world OTRF/Mordor Windows Sysmon JSON records (Event IDs 1 and 3)."""
    if _field(record, "Channel") != SYSMON_CHANNEL:
        raise RejectedRow("unsupported_otrf_event", "Expected the Sysmon Operational channel")
    native_type = _field(record, "EventID")
    event_type = str(native_type)
    if type(native_type) not in (int, str) or event_type not in {"1", "3"}:
        raise RejectedRow("unsupported_otrf_event", "Supported Sysmon event IDs are 1 and 3")

    hostname = _text(record, "Hostname", 256)
    _check_uint(record, "RecordNumber", 2**63 - 1)
    record_number = str(record["RecordNumber"]).strip()
    event_id = f"{hostname}:{record_number}"
    _check_time(record, "UtcTime", SYSMON_UTC, "a Sysmon UTC date-time")
    guid = _text(record, "ProcessGuid")
    if guid.startswith("{") and guid.endswith("}"):
        guid = guid[1:-1]
    if not PROCESS_GUID.fullmatch(guid) or UUID(guid).int == 0:
        raise _invalid("ProcessGuid", "a non-zero process UUID")
    _check_uint(record, "ProcessId", 2**32 - 1)
    _text(record, "Image")

    if event_type == "3":
        if _text(record, "Protocol").lower() not in {"tcp", "udp"}:
            raise _invalid("Protocol", "TCP or UDP")
        for side in ("Source", "Destination"):
            _check_ip(record, f"{side}Ip")
            _check_uint(record, f"{side}Port", 65535)
    return SourceIdentity(event_id, hostname, event_type)


def validate_network_sensor(record: dict) -> SourceIdentity:
    """Validate a detector alert on a single observed network flow."""
    event_id = _text(record, "event_id", 512)
    sensor = _text(record, "sensor_id", 256)
    _text(record, "signature_id", 256)
    _check_time(record, "occurred_at", ALERT_TIME, "a date-time with an explicit UTC offset")
    fields = {
        "protocol": {"tcp", "udp"},
        "confidence": {"low", "medium", "high"},
        "verdict": {"benign", "suspicious", "malicious"},
    }
    for key, allowed in fields.items():
        if _text(record, key) not in allowed:
            raise RejectedRow("invalid_network_sensor_event", f"{key} must be one of {', '.join(sorted(allowed))}")
    for side in ("source", "destination"):
        _check_ip(record, f"{side}_ip")
        _check_uint(record, f"{side}_port", 65535)
    return SourceIdentity(event_id, sensor, "network.alert")
