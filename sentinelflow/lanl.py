"""Identity evidence from the LANL Cyber1 authentication projection."""

from dataclasses import dataclass

from sentinelflow.connectors import RejectedRow, SourceIdentity

CONNECTOR = "lanl_auth"
PRODUCER = "lanl-cyber1-auth"
TEXT_FIELDS = ("source_user", "destination_user", "source_host", "destination_host",
               "authentication_type", "logon_type", "orientation")
TARGET_FIELDS = ("dataset_second", "account", "source_host", "destination_host")


def _integer(value, minimum):
    return type(value) is int and minimum <= value <= 2**63 - 1


def _text(value):
    return isinstance(value, str) and 0 < len(value) <= 256 and value.strip() == value and value.isprintable()


def validate_lanl(record: dict) -> SourceIdentity:
    expected = {*TEXT_FIELDS, "source_line", "dataset_second", "outcome"}
    if set(record) != expected or not _integer(record.get("source_line"), 1) or not _integer(record.get("dataset_second"), 0):
        raise RejectedRow("invalid_lanl_record", "LANL requires the auth projection and valid line and relative time")
    if (any(record[key] is not None and not _text(record[key]) for key in TEXT_FIELDS)
            or not all(_text(record[key]) for key in ("source_host", "destination_host"))
            or record["outcome"] not in ("Success", "Fail")):
        raise RejectedRow("invalid_lanl_record", "LANL identity, host or outcome fields do not match the projection")
    return SourceIdentity(str(record["source_line"]), PRODUCER, "auth.lanl_observed")


@dataclass(frozen=True)
class IdentityTarget:
    dataset_second: int
    account: str
    source_host: str
    destination_host: str

    @classmethod
    def parse(cls, value):
        if (not isinstance(value, dict) or set(value) != set(TARGET_FIELDS)
                or not _integer(value["dataset_second"], 0)
                or not all(_text(value[key]) for key in TARGET_FIELDS[1:])
                or value["source_host"] == value["destination_host"]):
            raise ValueError("Identity target requires an account, two distinct hosts and a LANL dataset second")
        return cls(**value)

    def matches(self, attributes):
        return (
            attributes["dataset_second"] == self.dataset_second
            and attributes["source_user"] == self.account
            and attributes["source_host"] == self.source_host
            and attributes["destination_host"] == self.destination_host
            and attributes["orientation"] == "LogOn"
            and attributes["logon_type"] == "Network"
        )
