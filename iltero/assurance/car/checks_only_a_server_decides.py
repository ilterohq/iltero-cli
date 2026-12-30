"""The checks a local run left open because only a server supplies a value they read.

The contract decides which checks count (``count_values_only_a_server_supplies``): only checks of assertions Iltero
ships, at the plan stage of a run no server opened. The stage counts them in a gap of its own. The summary, the
terminal and the report name each one, so a stage that passes never hides what it left open.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass
from typing import Any

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.checks_only_a_server_decides import count_values_only_a_server_supplies
from iltero_schemas.models.common.coverage_gaps import VALUE_ONLY_A_SERVER_SUPPLIES
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.scanners import ScannerRequirements
from iltero_schemas.models.common.verdicts import stage_scanner_requirements

from iltero.assurance.run.findings import subject_named


@dataclass(frozen=True)
class CheckOnlyAServerDecides:
    """One check left open: the assertion, and the subject it is about, as the stage's findings name it."""

    assertion: str
    subject: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def checks_only_a_server_decides(
    events: Iterable[AssuranceEvent], *, opened_by: str, stage: Stage, scanner_requirements: ScannerRequirements
) -> tuple[CheckOnlyAServerDecides, ...]:
    """The checks among one ``stage``'s ``events`` that the contract counts, in the order of the events."""
    checks: dict[tuple[str, str | None], list[AssuranceEvent]] = {}
    for event in events:
        checks.setdefault((event.assertion.id, event.subject.key), []).append(event)
    return tuple(
        CheckOnlyAServerDecides(assertion, subject_named(check[0].subject))
        for (assertion, _), check in checks.items()
        if count_values_only_a_server_supplies(
            check, opened_by=opened_by, stage=stage, scanner_requirements=scanner_requirements
        )
    )


def recorded_checks_only_a_server_decides(car: CAR) -> tuple[CheckOnlyAServerDecides, ...]:
    """The checks the record's plan stage left open for a server. Empty when it left none."""
    plan = car.stages.get(Stage.PLAN)
    if plan is None:
        return ()
    return checks_only_a_server_decides(
        (event for event in car.events_if_listed if event.evaluation.stage is Stage.PLAN),
        opened_by=car.run.opened_by,
        stage=Stage.PLAN,
        scanner_requirements=stage_scanner_requirements(plan),
    )


def gap_only_a_server_fills(checks: Sequence[CheckOnlyAServerDecides]) -> list[dict[str, Any]]:
    """The gap that counts ``checks`` in the stage's coverage. Empty when there is none."""
    return [{"kind": VALUE_ONLY_A_SERVER_SUPPLIES, "count": len(checks)}] if checks else []


def assertions_named(assertions: Iterable[str]) -> str:
    """The sentence that names each assertion once, in order of its id."""
    named = sorted(set(assertions))
    return f"{'Assertion' if len(named) == 1 else 'Assertions'}: {', '.join(named)}."
