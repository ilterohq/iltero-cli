"""Which evaluations of a record settle a check the plan stage postponed until after the deployment."""

from __future__ import annotations

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.iac.postponed_checks import CheckKey, PostponedCheck


def postponed_checks(car: CAR) -> tuple[PostponedCheck, ...]:
    """The checks the record's plan stage postponed. Empty when it postponed none."""
    plan = car.stages.get(Stage.PLAN)
    return tuple(plan.postponed_checks or ()) if plan is not None else ()


def check_key(event: AssuranceEvent) -> CheckKey:
    """The key of the check ``event`` evaluated, as a postponed check names it (``PostponedCheck.key``)."""
    return event.assertion.id, event.assertion.version, event.assertion.digest, event.subject.key or ""
