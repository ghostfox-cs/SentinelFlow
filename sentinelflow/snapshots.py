"""Frozen investigation manifest, ordering and content verification."""

import os
import re
import subprocess
from functools import cache
from hashlib import sha256
from uuid import NAMESPACE_URL, uuid5

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinelflow.evidence import EvidenceIntegrityError, canonical_integrity, inspect_evidence
from sentinelflow.models import CanonicalEvent, EvidenceRecord, SnapshotTimeline, SourceImportBatch
from sentinelflow.serialization import json_line

SNAPSHOT_VERSION = "1.1.0"


class SnapshotIntegrityError(EvidenceIntegrityError):
    """The persisted investigation content failed its snapshot checksum."""


@cache
def code_revision():
    value = os.environ.get("SENTINELFLOW_REVISION")
    if value is None:
        try:
            value = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True, stderr=subprocess.DEVNULL).strip()
        except (OSError, subprocess.CalledProcessError):
            return None
    return value if re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", value) else None


def _timeline_key(item):
    occurred_at = item["occurred_at"]
    if "dataset_second" in item:
        return (True, f"{item['dataset_second']:019}", f"{item['source_line']:019}", item["event_id"])
    if occurred_at is None:
        return (True, "", "", item["event_id"])
    second, _, fraction = occurred_at.removesuffix("Z").partition(".")
    return (False, second, fraction, item["event_id"])


def build_snapshot_inputs(session: Session, graph, batch_ids, previous, resolved):
    batches = list(session.scalars(select(SourceImportBatch).where(SourceImportBatch.id.in_(batch_ids))
                                  .order_by(SourceImportBatch.id)))
    events = list(session.scalars(select(CanonicalEvent).where(CanonicalEvent.origin_batch_id.in_(batch_ids))))
    # Unvalidated inputs stay in the operator catalog.
    refs = set(session.scalars(select(EvidenceRecord.evidence_ref).where(
        EvidenceRecord.batch_id.in_(batch_ids),
        EvidenceRecord.manifest["disposition"].astext != "rejected",
    )))
    refs.update(f"{event.origin_batch_id}:{event.origin_line_number}" for event in events)
    if graph["scenario"]:
        refs.add(graph["scenario"]["evidence_ref"])

    evidence = []
    for ref in sorted(refs):
        record, _ = inspect_evidence(session, ref)
        evidence.append({
            "evidence_ref": ref,
            "availability_at_build": record["availability"] if record else "legacy_unavailable",
            "integrity_at_build": record["integrity"] if record else "unavailable",
            "manifest_sha256": record["manifest_sha256"] if record else None,
            "byte_sha256": record.get("byte_sha256") if record else None,
            "event_id": record.get("event_id") if record else None,
            "disposition": record.get("disposition") if record else None,
            "origin": record.get("origin") if record and isinstance(record.get("origin"), dict) else None,
        })
    by_event = {event["event_id"]: sorted({item["entity_id"] for item in event["entities"]})
                for event in resolved["events"]}
    timeline = []
    canonical_digests = {}
    for event in events:
        if canonical_integrity(event)["status"] != "verified":
            continue
        event_id = str(event.id)
        canonical_digests[event_id] = event.canonical_payload_sha256
        row = {
            "event_id": event_id, "event_type": event.payload["event_type"],
            "occurred_at": event.payload["time"]["event_time"], "source_type": event.payload["source"]["source_type"],
            "entity_ids": by_event.get(event_id, []),
            "evidence_ref": f"{event.origin_batch_id}:{event.origin_line_number}",
            "evidence_status_at_build": "verified" if event_id in by_event else "unverified",
        }
        if event.payload["event_type"] == "auth.lanl_observed":
            row.update({key: event.payload["attributes"][key] for key in ("dataset_second", "source_line")})
        timeline.append(row)
    timeline.sort(key=_timeline_key)
    for batch in batches:
        if any(binding.get("status") == "pending" for binding in batch.source_bindings or []):
            graph["review"].append({"reason": "historical_source_identity_pending", "batch_id": str(batch.id)})
    parser_versions = {"psl": "1.0.0", "wazuh": "1.0.0"}
    for connector in ("network_sensor", "botsv3", "lanl_auth"):
        if any(batch.connector == connector for batch in batches):
            parser_versions[connector] = "1.0.0"
    manifest = {
        "batches": [{"batch_id": str(batch.id), "connector": batch.connector,
                     "source_bindings": batch.source_bindings} for batch in batches],
        "selected_event_ids": [item["event_id"] for item in timeline],
        "canonical_event_digests": canonical_digests,
        "parser_versions": parser_versions,
        "rule_version": graph["graph_version"], "code_sha": code_revision(),
        "source_registry_version": "1.0.0",
        "scenario_sha256": graph["scenario"]["sha256"] if graph["scenario"] else None,
        "evidence_index": evidence,
    }
    return {
        "snapshot_version": SNAPSHOT_VERSION, "snapshot_status": "frozen",
        "supersedes_snapshot_id": str(previous) if previous else None,
        "input_manifest": manifest,
    }, timeline


def timeline_rows(session, snapshot_id, *, offset=None, limit=None):
    query = select(SnapshotTimeline.position, SnapshotTimeline.details).where(
        SnapshotTimeline.snapshot_id == snapshot_id,
    ).order_by(SnapshotTimeline.position)
    if offset is not None:
        query = query.offset(offset).limit(limit)
    return session.execute(query).all()


def snapshot_digest(graph, timeline, edge_references):
    payload = {"graph": graph, "timeline": timeline, "edge_references": edge_references}
    return sha256(b"sentinelflow:snapshot:1.0.0\n" + json_line(payload)).hexdigest()


def require_frozen_snapshot(snapshot):
    if not snapshot or snapshot.get("snapshot_status") != "frozen" or not snapshot.get("snapshot_sha256"):
        raise SnapshotIntegrityError("frozen_snapshot_required")


def snapshot_id_for_digest(digest):
    return uuid5(NAMESPACE_URL, f"sentinelflow:frozen-investigation:1.0.0:{digest}")
