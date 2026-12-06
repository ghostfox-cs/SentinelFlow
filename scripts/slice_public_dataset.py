#!/usr/bin/env python3
"""Reproducibly slice public OTRF APT29 Sysmon archives into auditable JSONL benchmark fixtures."""

from __future__ import annotations

import argparse
import json
import re
import zipfile
from hashlib import sha256
from pathlib import Path, PureWindowsPath

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
ATTACK_RE = re.compile(r"(powershell|cmd\.exe|3aka3|rundll32|wscript|whoami|nltest)", re.IGNORECASE)
BENIGN_RE = re.compile(r"(svchost\.exe|dns\.exe|lsass\.exe|services\.exe|taskhostw\.exe|searchindexer\.exe)", re.IGNORECASE)


PUBLIC_FIELDS = (
    "Channel", "EventID", "Hostname", "RecordNumber", "UtcTime", "ProcessGuid", "ProcessId",
    "Protocol", "SourceIp", "SourcePort", "DestinationIp", "DestinationPort", "Initiated",
)
PROJECTION = "sysmon-metadata-v1"


def public_event_bytes(record: dict) -> bytes:
    """Keep only the event metadata used by the public benchmark."""
    projected = {key: record[key] for key in PUBLIC_FIELDS if key in record}
    if isinstance(record.get("Image"), str):
        projected["Image"] = PureWindowsPath(record["Image"]).name
    return (json.dumps(projected, ensure_ascii=True, sort_keys=True) + "\n").encode("ascii")


def file_sha256(path: Path) -> str:
    h = sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def slice_otrf_zip(archive: Path, out_dir: Path, *, max_per_slice: int = 8) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    archive_hash = file_sha256(archive)
    buckets: dict[str, list[bytes]] = {
        "otrf_attack_scranton.jsonl": [],
        "otrf_attack_powershell.jsonl": [],
        "otrf_benign_dns.jsonl": [],
        "otrf_benign_background.jsonl": [],
    }

    with zipfile.ZipFile(archive, "r") as zf:
        member = zf.namelist()[0]
        with zf.open(member, "r") as stream:
            for raw_line in stream:
                if all(len(v) >= max_per_slice for v in buckets.values()):
                    break
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if rec.get("Channel") != SYSMON_CHANNEL:
                    continue
                eid = rec.get("EventID")
                if eid not in (1, 3, "1", "3"):
                    continue
                host = str(rec.get("Hostname", ""))
                image = str(rec.get("Image", ""))
                cmd = str(rec.get("CommandLine", ""))
                combined = f"{image} {cmd}"
                out_bytes = public_event_bytes(rec)

                if len(buckets["otrf_attack_scranton.jsonl"]) < max_per_slice:
                    if host.upper().startswith("SCRANTON") and (ATTACK_RE.search(combined) or str(eid) == "3"):
                        buckets["otrf_attack_scranton.jsonl"].append(out_bytes)
                        continue
                if len(buckets["otrf_attack_powershell.jsonl"]) < max_per_slice:
                    if ATTACK_RE.search(combined) and str(eid) == "1":
                        buckets["otrf_attack_powershell.jsonl"].append(out_bytes)
                        continue
                if len(buckets["otrf_benign_dns.jsonl"]) < max_per_slice:
                    if "dns.exe" in image.lower() and str(eid) == "3":
                        buckets["otrf_benign_dns.jsonl"].append(out_bytes)
                        continue
                if len(buckets["otrf_benign_background.jsonl"]) < max_per_slice:
                    if BENIGN_RE.search(image) and not ATTACK_RE.search(combined) and str(eid) == "1":
                        buckets["otrf_benign_background.jsonl"].append(out_bytes)
                        continue

    slices_meta = {}
    for filename, rows in buckets.items():
        target = out_dir / filename
        payload = b"".join(rows)
        target.write_bytes(payload)
        slices_meta[filename] = {
            "rows": len(rows),
            "bytes": len(payload),
            "sha256": sha256(payload).hexdigest(),
        }

    manifest = {
        "schema_version": "1.0.0",
        "slicer_version": "1.1.0",
        "projection": PROJECTION,
        "source_archive": archive.name,
        "source_archive_sha256": archive_hash,
        "slices": slices_meta,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--otrf-zip", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--max-per-slice", type=int, default=8)
    args = parser.parse_args()
    manifest = slice_otrf_zip(args.otrf_zip, args.out, max_per_slice=args.max_per_slice)
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
