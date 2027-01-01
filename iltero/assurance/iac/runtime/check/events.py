"""The events of a runtime check run on a developer's machine.

Such a run has no applied identities, so no resource can be tied to a unit and no check can be decided. Every
evaluation is "not evaluated, subject unresolved", whatever the reading says.

For each assertion the run evaluates, there is one event for each resource the kept reading names of a type the
assertion selects. The resource is known by its cloud identifier alone. An assertion that selects none of the named
resources gets one event without a subject, and so does every assertion when the reading is empty. An assertion the
runtime check does not evaluate gets no event, because the stage lists it among the assertions left out.

The events say no policy engine ran. Everything comes from the kept, redacted reading, so a resource whose name
redaction hid has no event of its own.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from iltero_schemas.categories.common.shipped import SHIPPED_CATEGORY_TABLE
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.common.subjects import subject_key
from iltero_schemas.models.iac.identity_resolution import read_identity_named
from iltero_schemas.models.iac.runtime_evaluation_files import MAX_EVALUATIONS
from iltero_schemas.models.iac.runtime_resolutions import SUBJECT_UNRESOLVED, named_of_a_selected_type

from iltero.assurance.evaluation.compile import CompiledAssertion, CompiledSet
from iltero.assurance.evaluation.provenance import RunProvenance
from iltero.assurance.evaluation.runner import (
    RunInputs,
    StageRun,
    checked_run,
    no_subject,
    ordered_for_stage,
    runner_status,
)
from iltero.assurance.iac.runtime.check.reading import KeptReading
from iltero.core.exceptions import InvalidInputError


def local_runtime_run(compiled: CompiledSet, reading: KeptReading, run: RunProvenance) -> StageRun:
    """The events of a local runtime check, with the counts of its subjects.

    ``compiled`` holds the assertions the runtime stage evaluates. An ``EvaluatorError`` says it holds an assertion of
    another stage, as for every stage. An ``InvalidInputError`` says the run would list more evaluations than the
    contract allows one runtime stage.
    """
    assertions = ordered_for_stage(compiled, Stage.RUNTIME)
    named = {assertion.stem: _named_by(assertion, reading) for assertion in assertions}
    refuse_too_many_evaluations(
        sum(max(1, len(names)) for names in named.values()),
        "Declare fewer assertions, or give a report of fewer resources.",
    )
    inputs = RunInputs(compiled, None, None, run)
    events = [
        _event(inputs, assertion, _subject_of(assertion, name, reading))
        for assertion in assertions
        for name in _one_each(named[assertion.stem])
    ]
    counts = Counter(event["evaluation"]["status"] for event in events)
    return checked_run(Stage.RUNTIME, events, counts, {stem: len(names) for stem, names in named.items()}, [], 0)


def refuse_too_many_evaluations(listed: int, next_step: str) -> None:
    """Refuse a stage that would list more evaluations than the contract allows one runtime stage."""
    if listed > MAX_EVALUATIONS:
        raise InvalidInputError(
            f"The check would list {listed} evaluations, and a runtime check may list at most {MAX_EVALUATIONS}. "
            f"{next_step}"
        )


def _one_each(names: list[str]) -> list[str | None]:
    """``names``, each once, or a single ``None`` when there are none: the assertion's one event without a subject."""
    return [*names] if names else [None]


def _named_by(assertion: CompiledAssertion, reading: KeptReading) -> list[str]:
    """The resources of the kept reading that ``assertion`` selects, by cloud identifier."""
    if reading.contract_reading is None:
        return []
    return named_of_a_selected_type(assertion.declared_target, reading.contract_reading, SHIPPED_CATEGORY_TABLE)


def _subject_of(assertion: CompiledAssertion, name: str | None, reading: KeptReading) -> dict[str, Any]:
    """The subject of an event: the resource called ``name``, or none when the assertion selects no named resource."""
    if name is None or reading.contract_reading is None:
        return no_subject(assertion.target.kind)
    read = read_identity_named(reading.contract_reading.covers.provider, name)
    identity = Identity(scheme=read.scheme, value=read.value)
    return {
        "kind": "resource",
        "key": subject_key("resource", [identity]),
        "identities": [identity.model_dump(mode="json")],
    }


def _event(inputs: RunInputs, assertion: CompiledAssertion, subject: dict[str, Any]) -> dict[str, Any]:
    """One event: the assertion's evaluation could not be made, because no resource resolves to the unit."""
    status, reason = SUBJECT_UNRESOLVED
    return inputs.event(assertion, subject, runner_status(Stage.RUNTIME, status, reason, None), None, None)
