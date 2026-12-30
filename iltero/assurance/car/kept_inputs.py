"""The checks of a record's evaluation inputs that the contract leaves to the reader (``kept_file_problems``).

- Each input is for the evaluation that names it: the same assertion, activity, stage and subject.
- For an IaC change, the record's redaction policy would hide nothing more in it.

An input that cannot be read is passed over here, because the contract's own check already reports it.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.change_types.iac.change import IacChange
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.context import PARTS, AssuranceContext
from iltero_schemas.models.common.input_event_ties import input_event_problem
from iltero_schemas.models.common.kept_input_reader import read_kept_input_document
from iltero_schemas.redaction.common.paths import dotted
from iltero_schemas.redaction.iac.evaluation_inputs import evaluation_input_redaction_problems

# The parts that say nothing about which evaluation an input is for. They can be large, so they are not held.
_NOT_COMPARED: Final[dict[str, None]] = {name: None for name in PARTS if name not in ("subject", "evaluation")}


def input_problems(car: CAR, inputs: Mapping[str, bytes]) -> list[tuple[str, str]]:
    """What is wrong with the input of each evaluation, as (where, what) pairs. ``inputs`` holds the bytes of each kept
    input by its digest."""
    reader = _Inputs(car, inputs)
    problems: list[tuple[str, str]] = []
    for index, event in enumerate(car.events_if_listed):
        named = event.provenance.input_digest
        if named is None or event.provenance.scanner_checks is not None:
            continue
        found = reader.read(named)
        if found is None:
            continue
        context, hidden = found
        where = f"events.{index}.provenance.input_digest"
        another = input_event_problem(context, event)
        if another is not None:
            problems.append((where, another))
        if hidden is not None:
            what = f"names an evaluation input holding a value the redaction policy hides, at {hidden}"
            problems.append((where, what))
    return problems


class _Inputs:
    """The kept inputs, each read once."""

    def __init__(self, car: CAR, inputs: Mapping[str, bytes]) -> None:
        self.policy = car.redaction_policy if isinstance(car.change, IacChange) else None
        self.inputs = inputs
        self._read: dict[str, tuple[AssuranceContext, str | None] | None] = {}
        # The inputs of one stage share large fields, such as the plan, so each distinct field is checked once.
        self._checked: dict[tuple[str, str], str | None] = {}

    def read(self, named: str) -> tuple[AssuranceContext, str | None] | None:
        """What the input says it is for, and where the first value the policy would hide sits in it. ``None`` for an
        input that cannot be read."""
        if named not in self._read:
            self._read[named] = None
            read = read_kept_input_document(self.inputs.get(named), named)
            if not isinstance(read, str):
                context, document = read
                self._read[named] = context.model_copy(update=_NOT_COMPARED), self._first_hidden(document)
        return self._read[named]

    def _first_hidden(self, document: dict[str, Any]) -> str | None:
        if self.policy is None:
            return None
        for field, value in document.items():
            key = (field, digest(canonical_bytes(value)))
            if key not in self._checked:
                result = evaluation_input_redaction_problems(self.policy, {field: value})
                self._checked[key] = dotted(tuple(result.problems[0].path)) if result.problems else None
            if self._checked[key] is not None:
                return self._checked[key]
        return None
