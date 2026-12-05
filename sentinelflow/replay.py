"""Rebase Task 02's fixed synthetic Sysmon alerts for a local activity."""

import json
from copy import deepcopy
from datetime import UTC, datetime
from functools import cache
from uuid import UUID, uuid5

from sentinelflow.contracts import ROOT
from sentinelflow.serialization import timestamp

REFERENCE_CASE = ROOT / "fixtures/contracts/cases/awareness-001"


@cache
def _reference_events() -> tuple[datetime, list[dict]]:
    with (REFERENCE_CASE / "psl.jsonl").open(encoding="utf-8") as stream:
        submission = json.loads(next(stream))
    with (REFERENCE_CASE / "wazuh.jsonl").open(encoding="utf-8") as stream:
        endpoint_events = [json.loads(line) for line in stream]
    return datetime.fromisoformat(submission["occurred_at"]), endpoint_events


def terminal_events(campaign_id: UUID, started_at: datetime) -> list[dict]:
    reference_start, reference_events = _reference_events()
    offset = started_at.astimezone(UTC) - reference_start

    replayed = []
    for index, reference in enumerate(reference_events, start=1):
        event = deepcopy(reference)
        win = event["data"]["win"]
        eventdata = win["eventdata"]
        system = win["system"]

        alert_time = datetime.fromisoformat(event["timestamp"]) + offset
        occurrence = datetime.fromisoformat(eventdata["utcTime"]).replace(tzinfo=UTC) + offset
        system_time = datetime.fromisoformat(system["systemTime"]) + offset
        event["timestamp"] = alert_time.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "+0000")
        event["id"] = f"{int(alert_time.timestamp())}.{campaign_id.int * 100 + index}"
        eventdata["utcTime"] = occurrence.replace(tzinfo=None).isoformat(" ", timespec="milliseconds")
        eventdata["processGuid"] = "{" + str(uuid5(campaign_id, eventdata["processGuid"])) + "}"
        system["systemTime"] = timestamp(system_time)
        replayed.append(event)
    return replayed
