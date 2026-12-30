"""Check an event against the shared contract before it goes anywhere.

An event the contract refuses is a defect in the runner, never something
the evaluator or a policy produced; the refusal names the field and the
rule, and never carries a value.
"""

from __future__ import annotations

from typing import Any

from iltero_schemas.models.common.event import AssuranceEvent
from pydantic import ValidationError

from iltero.core.exceptions import EvaluatorError, contract_problems


def check_event(event: dict[str, Any]) -> dict[str, Any]:
    """Return ``event`` when the contract accepts it; raise ``EvaluatorError`` naming the problems otherwise."""
    checked_event(event)
    return event


def checked_event(event: dict[str, Any]) -> AssuranceEvent:
    """``event`` as the contract reads it; raise ``EvaluatorError`` naming the problems when the contract refuses it."""
    try:
        return AssuranceEvent.model_validate(event)
    except ValidationError as exc:
        problems = contract_problems(exc)
        assertion_id = event.get("assertion", {}).get("id", "?") if isinstance(event.get("assertion"), dict) else "?"
        raise EvaluatorError(
            f"The event the CLI built for {assertion_id} breaks iltero-schemas rules: {problems}"
        ) from None
