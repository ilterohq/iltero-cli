"""The events of one unit's runtime check in a run the server opened.

For each assertion the stage evaluates, there is one event for each resource of the unit that the assertion selects.
The scanner check mapping the server served says which of the scanner's checks decide the assertion, and the shared
contract gives each verdict from the kept report. An assertion that the mapping does not map is not evaluated for those
resources. An assertion that selects no resource of the unit gets one event without a subject. It says the subject
could not be resolved when something of the unit might have been missed, and otherwise that nothing is in scope.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from typing import Any, Final

from iltero_schemas.categories.iac.addresses import RESOURCE_TYPE_OF_ADDRESS
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.common.subjects import subject_key
from iltero_schemas.models.iac.identity_resolution import identity_key
from iltero_schemas.models.iac.runtime_resolution_files import RuntimeResolutionEntry
from iltero_schemas.models.iac.runtime_resolutions import NOTHING_SELECTED, SUBJECT_UNRESOLVED
from iltero_schemas.models.iac.scanner_check_mapping import ScannerChecks
from iltero_schemas.models.iac.scanner_verdicts import deployed_resource_verdicts
from iltero_schemas.models.iac.tool_names import ADDRESS_SCHEMES
from iltero_schemas.models.iac.unread_resources import UnreadEntry, selected_by, selects_type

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
from iltero.assurance.iac.run.scanner_check_mappings import assertion_mapping_of
from iltero.assurance.iac.run.scanner_events import scanner_event
from iltero.assurance.iac.runtime.check.events import refuse_too_many_evaluations
from iltero.assurance.iac.runtime.check.reading import KeptReading

_NO_DECIDER = ("not_evaluated", "evaluator_unavailable")
# What the user of a run does when it asks for too much. The server chooses its assertions.
TRACKED_FEWER: Final = "Ask whoever runs the server to require fewer assertions for this environment."


def tracked_runtime_run(
    compiled: CompiledSet,
    reading: KeptReading,
    resolutions: Sequence[RuntimeResolutionEntry],
    unread: Sequence[UnreadEntry] | None,
    unit: str,
    run: RunProvenance,
) -> StageRun:
    """The events of one unit, with the counts of its subjects.

    ``resolutions`` are the resources of the reading that belong to ``unit``. ``unread`` lists what the reading left
    unseen of the unit's applied identities document, and is ``None`` when the unit was served none.
    """
    assertions = ordered_for_stage(compiled, Stage.RUNTIME)
    # The type of each resource is read from its address once, not once for every assertion.
    typed = [(entry, RESOURCE_TYPE_OF_ADDRESS[entry.tool](entry.address)) for entry in resolutions]
    selected = {assertion.stem: _selected(assertion, typed) for assertion in assertions}
    refuse_too_many_evaluations(sum(max(1, len(found)) for found in selected.values()), TRACKED_FEWER)
    inputs = RunInputs(compiled, None, None, run)
    events: list[dict[str, Any]] = []
    for assertion in assertions:
        found = selected[assertion.stem]
        if not found:
            events.append(_without_a_subject(inputs, assertion, unread))
            continue
        checks = _checks_of(assertion, reading)
        subjects = [_subject(entry, unit) for entry in found]
        if checks is None or reading.scan is None:
            events.extend(_undecided(inputs, assertion, subject) for subject in subjects)
            continue
        mapped, decided = checks
        verdicts = deployed_resource_verdicts(decided, reading.scan.observations, [entry.identity for entry in found])
        events.extend(
            scanner_event(
                run,
                Stage.RUNTIME,
                assertion,
                decided,
                reading.scan.observations,
                verdicts[identity_key(entry.identity)],
                mapped,
                subject,
                None,
            )
            for entry, subject in zip(found, subjects, strict=True)
        )
    counts = Counter(event["evaluation"]["status"] for event in events)
    return checked_run(Stage.RUNTIME, events, counts, {stem: len(found) for stem, found in selected.items()}, [], 0)


def _selected(
    assertion: CompiledAssertion, typed: Sequence[tuple[RuntimeResolutionEntry, str | None]]
) -> list[RuntimeResolutionEntry]:
    """The resources of the unit whose type ``assertion`` selects."""
    return [
        entry
        for entry, resource_type in typed
        if selects_type(assertion.declared_target, entry.tool, entry.identity.provider, resource_type)
    ]


def _checks_of(assertion: CompiledAssertion, reading: KeptReading) -> tuple[str, ScannerChecks] | None:
    """The mapped checks of the scanner that decide ``assertion`` at this stage, with the digest that names them, or
    ``None`` when the served mapping names none."""
    mapping = assertion_mapping_of(reading.mappings, assertion)
    if mapping is None:
        return None
    for checks in mapping.scanner_checks:
        if checks.stage is Stage.RUNTIME and checks.tool == reading.tool:
            return mapping.scanner_checks_digest(checks), checks
    return None


def _subject(entry: RuntimeResolutionEntry, unit: str) -> dict[str, Any]:
    """The resource as an event names it: its address in the unit, then its cloud identifier."""
    identities = [
        Identity(scheme=ADDRESS_SCHEMES[entry.tool], value=entry.address, scope={"unit": unit}),
        Identity(scheme=entry.identity.scheme, value=entry.identity.value),
    ]
    return {
        "kind": "resource",
        "key": subject_key("resource", identities),
        "identities": [identity.model_dump(mode="json") for identity in identities],
    }


def _undecided(inputs: RunInputs, assertion: CompiledAssertion, subject: dict[str, Any]) -> dict[str, Any]:
    status, reason = _NO_DECIDER
    return inputs.event(assertion, subject, runner_status(Stage.RUNTIME, status, reason, None), None, None)


def _without_a_subject(
    inputs: RunInputs, assertion: CompiledAssertion, unread: Sequence[UnreadEntry] | None
) -> dict[str, Any]:
    """The one event of an assertion that selects no resource of the unit that the reading named."""
    missed = unread is None or any(selected_by(entry, [assertion.declared_target]) for entry in unread)
    status, reason = SUBJECT_UNRESOLVED if missed else NOTHING_SELECTED
    return inputs.event(
        assertion,
        no_subject(assertion.target.kind),
        runner_status(Stage.RUNTIME, status, reason, None),
        None,
        None,
    )
