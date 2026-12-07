"""Versioned, snapshot-scoped planning contract for defensive investigations."""

from dataclasses import dataclass
from itertools import islice
from typing import Literal, Protocol
from uuid import UUID

from sentinelflow.policy import SKILL_CATALOG, NoSkillParameters, SkillRequest, UNRECOGNIZED_SKILL

PLANNER_INTERFACE_VERSION = "1.0.0"
MAX_EVIDENCE_ITEMS = 64
SkillName = Literal[
    "check_source_coverage", "inspect_timeline", "expand_entity_neighborhood",
    "check_assignment_gaps", "inspect_conflicts", "verify_evidence_ref",
]


@dataclass(frozen=True, slots=True)
class EvidenceHandle:
    ref: str
    event_type: str


@dataclass(frozen=True, slots=True)
class AvailableSkill:
    name: SkillName
    version: str
    cost: int


@dataclass(frozen=True, slots=True)
class StepResult:
    skill: str
    decision: str
    counters: tuple[tuple[str, int], ...]


@dataclass(frozen=True, slots=True)
class PlannerContext:
    interface_version: str
    snapshot_id: UUID
    domain: Literal["identity", "general"]
    event_count: int
    gap_count: int
    remaining_budget: int
    evidence: tuple[EvidenceHandle, ...]
    skills: tuple[AvailableSkill, ...]
    history: tuple[StepResult, ...]


@dataclass(frozen=True, slots=True)
class PlanStep:
    skill: SkillName


class InvestigationPlanner(Protocol):
    """A planner chooses the next read-only skill or stops with None."""

    planner_id: str

    def plan(self, context: PlannerContext) -> PlanStep | None: ...


def step_request(choice, snapshot_id):
    name = choice.skill if type(choice) is PlanStep and type(choice.skill) is str else UNRECOGNIZED_SKILL
    return SkillRequest(name, snapshot_id, NoSkillParameters(), "external_reasoner_request", [], [])


def build_context(snapshot, timeline, verified_refs, history, remaining_budget):
    handles = (EvidenceHandle(row["evidence_ref"], row["event_type"]) for row in timeline
               if row["evidence_ref"] in verified_refs)
    evidence = tuple(islice(handles, MAX_EVIDENCE_ITEMS))
    return PlannerContext(
        PLANNER_INTERFACE_VERSION, UUID(snapshot["snapshot_id"]),
        "identity" if any(row["event_type"] == "auth.lanl_observed" for row in timeline) else "general",
        len(timeline), len(snapshot.get("gaps", [])), remaining_budget, evidence,
        tuple(AvailableSkill(name, skill["version"], skill["cost"]) for name, skill in SKILL_CATALOG.items()
              if skill["cost"] <= remaining_budget),
        tuple(StepResult(row["skill_name"], row["guardrail_decision"],
                         tuple(sorted((key, value) for key, value in row["result"].items() if type(value) is int)))
              for row in history),
    )
