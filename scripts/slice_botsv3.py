"""Reproduce the two minimized BOTS v3 investigation slices offline."""

import argparse
import csv
import json
import re
import subprocess
import tarfile
from datetime import UTC, datetime
from hashlib import file_digest, sha256
from ntpath import basename, splitext
from pathlib import Path
from tempfile import TemporaryDirectory
from xml.etree import ElementTree

from sentinelflow.botsv3 import MAIL, SMTP, SYSMON, validate_botsv3
from sentinelflow.serialization import json_line, timestamp

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures/benchmark/v0.2/botsv3"
BUCKET_ROOT = "botsv3_data_set/var/lib/splunk/botsv3/db"
CSV_FIELDS = {"_time", "source", "host", "sourcetype", "_raw", "_meta"}
CSV_SOURCETYPES = {f"sourcetype::{source}" for source in (MAIL, SMTP, SYSMON)}


def identity(kind: str, *parts: str) -> str:
    digest = sha256(json_line(["botsv3-projection-v1", kind, *parts])).hexdigest()
    return digest if kind == "event" else f"{kind}-{digest[:32]}"


def message_id(raw: str) -> str:
    # Unfold a header value while preserving the case-sensitive left side.
    token = re.sub(r"\r?\n[ \t]+", " ", raw).strip()
    return identity("message", token)


def project_sysmon(raw: str) -> tuple[str, str, str, dict]:
    root = ElementTree.fromstring(raw)
    system = root.find("{*}System")
    native_type = system.findtext("{*}EventID")
    host = system.findtext("{*}Computer").casefold()
    data = {field.attrib["Name"]: field.text for field in root.findall("{*}EventData/{*}Data")}
    occurrence = data["UtcTime"].replace(" ", "T") + "Z"
    details = {
        "host_id": identity("host", host),
        "process_id": identity("process", host, data["ProcessGuid"].casefold()),
        "process_name": basename(data["Image"]).casefold(),
    }
    if native_type == "11":
        target = data["TargetFilename"].casefold()
        extension = splitext(target)[1].lstrip(".")
        details.update(file_id=identity("file", host, target), file_extension=extension or "none")
    if native_type == "3":
        details.update(
            peer_id=identity("peer", data["DestinationIp"]),
            protocol=data["Protocol"].casefold(),
            destination_port=int(data["DestinationPort"]),
        )
    return native_type, system.findtext("{*}EventRecordID"), occurrence, details


def project(row: dict, raw_sha256: str) -> dict:
    sourcetype = row["sourcetype"].removeprefix("sourcetype::")
    host = row["host"].removeprefix("host::").casefold()
    raw = row["_raw"]
    if sourcetype == MAIL:
        data = json.loads(raw)
        recipient = data["RecipientAddress"].casefold()
        native = "mail_trace"
        locator = identity("event", data["MessageTraceId"], recipient)
        occurrence = data["DateReceived"]
        details = {
            "message_id": message_id(data["MessageId"]),
            "recipient_id": identity("recipient", recipient),
            "status": data["Status"].casefold(),
        }
    elif sourcetype == SMTP:
        data = json.loads(raw)
        native = "smtp_transaction"
        occurrence = data["timestamp"]
        locator = identity("event", data["flow_id"], occurrence)
        details = {"message_id": message_id(data["msg_id"]), "response_code": int(data["response_code"])}
    elif sourcetype == SYSMON:
        native, locator, occurrence, details = project_sysmon(raw)
    else:
        raise ValueError(f"Unexpected selected sourcetype: {sourcetype}")
    result = {
        "event_id": identity("event", sourcetype, host, locator),
        "producer_id": identity("producer", sourcetype, host),
        "sourcetype": sourcetype,
        "native_type": native,
        "occurred_at": occurrence,
        "splunk_time": timestamp(datetime.fromtimestamp(float(row["_time"]), UTC)),
        "raw_sha256": raw_sha256,
        "data": details,
    }
    validate_botsv3(result)
    return result


def project_cases(csv_path: Path, spec: dict, output: Path) -> dict:
    wanted = {digest for rows in spec["cases"].values() for digest in rows}
    records = {}
    csv.field_size_limit(16 * 1024 * 1024)
    with csv_path.open(encoding="utf-8", errors="surrogateescape", newline="") as handle:
        reader = csv.DictReader(handle)
        if set(reader.fieldnames or ()) != CSV_FIELDS:
            raise ValueError("Expected Splunk exporttool CSV header")
        for row in reader:
            if row["sourcetype"] not in CSV_SOURCETYPES:
                continue
            digest = sha256(row["_raw"].encode("utf-8", errors="surrogateescape")).hexdigest()
            if digest in wanted:
                record = project(row, digest)
                if digest in records and records[digest] != record:
                    raise ValueError(f"Conflicting export metadata for selected event {digest}")
                records[digest] = record
    if missing := wanted.difference(records):
        raise ValueError(f"Selected source events missing: {sorted(missing)}")
    output.mkdir(parents=True, exist_ok=True)
    manifest = {}
    for case, digests in spec["cases"].items():
        content = b"".join(json_line(records[digest]) for digest in digests)
        filename = f"{case}.jsonl"
        (output / filename).write_bytes(content)
        manifest[filename] = {"rows": len(digests), "bytes": len(content), "sha256": sha256(content).hexdigest()}
    (output / "manifest.json").write_bytes(json_line({"projection_version": spec["projection_version"], "slices": manifest}))
    return manifest


def slice_archive(archive: Path, splunk: Path, output: Path) -> dict:
    spec = json.loads((FIXTURES / "selection.json").read_bytes())
    with archive.open("rb") as handle:
        if file_digest(handle, "sha256").hexdigest() != spec["archive_sha256"]:
            raise ValueError("Archive SHA-256 does not match the pinned BOTS v3 release")
    bucket = f"{BUCKET_ROOT}/{spec['bucket']}"
    with TemporaryDirectory(prefix="sf-botsv3-") as tmp:
        location = Path(tmp)
        with tarfile.open(archive, "r:gz") as source:
            members = [member for member in source if member.name.startswith(bucket + "/")]
            if not members or any(not (member.isfile() or member.isdir()) for member in members):
                raise ValueError("Expected regular files in the selected BOTS v3 bucket")
            source.extractall(location, members=members, filter="data")
        export = location / "bucket.csv"
        subprocess.run([str(splunk.resolve()), "cmd", "exporttool", str(location / bucket), str(export), "-csv"], check=True)
        return project_cases(export, spec, output)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--splunk", type=Path, required=True, help="Path to the local Splunk bin/splunk executable")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(slice_archive(args.archive, args.splunk, args.out), indent=2))


if __name__ == "__main__":
    main()
