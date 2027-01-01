"""One result beside the planned hops of a lab scenario (spec 09_viewer section 3.6, page 4). No Streamlit here.

This is a comparison with the lab plan, not a result of the study. The only file read is the hand-written plan,
``src/answer_key/intended_steps.json``; approved answer keys are never read (VW-18). Hops and paths are the rows of
``hops.csv`` and ``ranked_paths.csv``.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from .results import Row, distinct, split

__all__ = ["SCENARIOS", "FOUND", "OTHER_SOURCE", "NOT_FOUND", "Step", "Check", "Comparison", "load_plan", "check",
           "compare"]

PLAN_FILE = Path(__file__).resolve().parents[1] / "answer_key/intended_steps.json"
SCENARIOS = ("S01", "S02", "S03", "S04", "S05", "S06", "S07")
FOUND, OTHER_SOURCE, NOT_FOUND = "found", "found, other source host", "not found"
# WHY attack_pair is an attack: it is one of two attack steps of a scenario that are compared as a pair.
ROLE_NAMES = {"attack": "planned attack hop", "attack_pair": "planned attack hop", "benign": "planned benign hop"}


@dataclass(frozen=True)
class Step:
    """A planned move. ``target_host`` is None when the plan names no target: then any target matches."""
    id: str
    role_name: str
    source_host: str
    target_host: str | None
    protocol: str
    account: str

    @property
    def is_attack(self) -> bool:
        return self.role_name == ROLE_NAMES["attack"]


@dataclass(frozen=True)
class Check:
    """A planned move, its result, and the hops that are shown for it."""
    step: Step
    result: str
    hops: list[Row]

    @property
    def seen_sources(self) -> list[str]:
        """The source hosts of the shown hops; an empty text is an unknown source host."""
        return distinct(h["source_host"] for h in self.hops)


@dataclass(frozen=True)
class Comparison:
    """All planned moves of a scenario, and the path that covers the most planned attack hops (None: no path does)."""
    checks: list[Check]
    planned_attacks: int
    best: Row | None
    covered: int


def _step(raw: Mapping[str, Any]) -> Step:
    return Step(raw["id"], ROLE_NAMES[raw["role"]], raw["source_host"], raw["target_host"], raw["protocol"],
                raw["account"])


def load_plan(path: Path = PLAN_FILE) -> dict[str, list[Step]]:
    """Scenario name -> its planned moves. The planned LSASS reads are not compared."""
    plan = json.loads(path.read_text(encoding="utf-8"))["scenarios"]
    return {name.upper(): [_step(s) for s in body["steps"] if s["kind"] == "move"] for name, body in plan.items()}


def _matches(step: Step, hop: Row) -> bool:
    """Target, protocol and account; the source host is compared afterwards."""
    return (step.target_host in (None, hop["target_host"]) and hop["protocol"].startswith(step.protocol.lower())
            and step.account in split(hop["member_accounts"]))


def check(step: Step, hops: Iterable[Row]) -> Check:
    """The result of one planned move. Hops from the planned source host win; without one, all matches are shown."""
    matches = [h for h in hops if _matches(step, h)]
    same = [h for h in matches if h["source_host"] == step.source_host]
    return Check(step, FOUND if same else OTHER_SOURCE if matches else NOT_FOUND, same or matches)


def compare(steps: Sequence[Step], hops: Sequence[Row], paths: Sequence[Row]) -> Comparison:
    """``paths`` are the ``full`` paths in file order. The best one covers the most planned attack hops; then the
    lowest rank wins, then file order."""
    checks = [check(s, hops) for s in steps]
    attacks = [{h["hop_id"] for h in c.hops} for c in checks if c.step.is_attack]

    def covered(path: Row) -> int:
        """Planned hops, not hops: two hops that match one planned hop count once."""
        return sum(not ids.isdisjoint(split(path["hop_ids"])) for ids in attacks)

    best = min(paths, key=lambda p: (-covered(p), int(p["rank"])), default=None)
    number = covered(best) if best else 0
    return Comparison(checks, len(attacks), best if number else None, number)
