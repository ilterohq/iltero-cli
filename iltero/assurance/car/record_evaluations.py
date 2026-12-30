"""How a reader gets the evaluations of a record, whichever kind of record it is.

Most records list their evaluations as events. A runtime check's record lists none. It keeps its evaluations in files
beside it, and lists in its body only a row for each check, the counts of each row, and the first evaluations that did
not pass. Each helper here says what a reader gets from either kind of record, so no reader of events has to branch on
the activity.
"""

from __future__ import annotations

from typing import Any

from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.iac.postponed_checks import settles_a_postponed_check
from iltero_schemas.models.iac.runtime_evaluation_reading import EvaluationObserver
from iltero_schemas.models.iac.runtime_events import event_of
from iltero_schemas.models.iac.runtime_file_checks import RuntimeFileProblems
from iltero_schemas.models.iac.runtime_listed_evaluations import LISTED_STATUS_ORDER, failed_or_undecided_count
from iltero_schemas.models.iac.runtime_record_rows import record_rows

from iltero.assurance.car.loaded_record import Record
from iltero.assurance.run.explain import plural
from iltero.core.exceptions import IntegrityError


def listed_runtime_events(car: CAR) -> list[AssuranceEvent]:
    """The evaluations a runtime check's record lists itself, as events: those that failed or were not decided, up to
    the most the record may list. Empty for a record of any other kind."""
    change = car.change
    if not isinstance(change, IacRuntimeCheck):
        return []
    rows = {row.assertion.id: row for row in change.evaluations.checks}
    return [event_of(each, rows[each.assertion_id], car, change) for each in change.evaluations.failed_or_undecided]


def evaluates_nothing(car: CAR) -> bool:
    """Whether the record holds no evaluation at all. A runtime check's record lists no event even when it holds
    evaluations, so its count says it."""
    change = car.change
    if isinstance(change, IacRuntimeCheck):
        return change.evaluations.count == 0
    return not car.listed_events


def stage_results(car: CAR, stage: Stage) -> list[tuple[str, str]]:
    """The assertion id and status of each result of ``stage``: one pair for each event the record lists, or, for the
    runtime stage of a runtime check's record, one pair for each outcome its rows count."""
    rows = record_rows(car) if stage is Stage.RUNTIME else None
    if rows is not None:
        return [(row.assertion.id, outcome.status) for row in rows for outcome in row.outcomes]
    return [
        (each.assertion.id, each.evaluation.status) for each in car.events_if_listed if each.evaluation.stage is stage
    ]


def observe_listed_evaluations(
    record: Record, runtime: RuntimeFileProblems | None, observer: EvaluationObserver
) -> None:
    """Give every evaluation the record lists as an event, in order, to ``observer``, once. A runtime check lists none.
    It was shown its evaluations while its files were checked (``check_record``), and ``runtime`` says how far they
    were read: when they were not all read, or when ``runtime`` is missing, this raises ``IntegrityError``."""
    if not isinstance(record.car.change, IacRuntimeCheck):
        for index, event in enumerate(record.car.listed_events):
            observer.see(index, event)
    elif runtime is None or runtime.evaluations_read != "complete":
        raise IntegrityError("the evaluation files of the record could not all be read")


def not_given_message(count: int) -> str:
    """What is said when ``count`` files of a runtime check that the record lists are not given, and how to list
    them."""
    return (
        f"{plural(count, 'file of a runtime check is', 'files of a runtime check are')} not given. "
        "Run `iltero record verify` to list them"
    )


def listed_of_all(car: CAR) -> tuple[int, int] | None:
    """How many evaluations that failed or were not decided a runtime check's record lists, and how many its rows
    count, when the record lists fewer than the rows count. ``None`` for a record that lists every one."""
    change = car.change
    totals = failed_and_undecided_totals(car)
    if totals is None or not isinstance(change, IacRuntimeCheck):
        return None
    listed, total = len(change.evaluations.failed_or_undecided), sum(totals)
    return (listed, total) if listed < total else None


def partial_list_sentence(car: CAR) -> str | None:
    """What a report says when the record lists only some of the evaluations that failed or were not decided."""
    found = listed_of_all(car)
    if found is None:
        return None
    return (
        f"The record lists {found[0]} of the {found[1]} evaluations that failed or were not decided. "
        "The evaluation files hold the rest."
    )


def failed_and_undecided_totals(car: CAR) -> tuple[int, int] | None:
    """The evaluations that failed, and those that were not decided, as a runtime check's rows count them. ``None``
    for a record whose events are listed."""
    rows = record_rows(car)
    if rows is None:
        return None
    failed = failed_or_undecided_count(rows, "fail")
    return failed, sum(failed_or_undecided_count(rows, status) for status in LISTED_STATUS_ORDER) - failed


def listed_event_documents(record: Record) -> list[dict[str, Any]]:
    """The evaluations the record lists, as documents. A runtime check's record lists those that did not pass in its
    body, and keeps the others in files."""
    if isinstance(record.car.change, IacRuntimeCheck):
        return [event.model_dump(mode="json") for event in listed_runtime_events(record.car)]
    events: list[dict[str, Any]] = record.document["events"]
    return events


def executor_document(record: Record) -> dict[str, Any]:
    """Who ran the evaluations, as a document: the executor of a runtime check's body, or of the first event; empty
    when the record lists no event."""
    change = record.car.change
    if isinstance(change, IacRuntimeCheck):
        return change.evaluations.executor.model_dump(mode="json")
    events = record.document["events"]
    found = events[0].get("provenance") if events else None
    executor = found.get("executor") if isinstance(found, dict) else None
    return executor if isinstance(executor, dict) else {}


def assertions_with_a_result_about_no_resource(car: CAR, stage: Stage) -> set[str]:
    """The assertions of ``stage``, as ``id@version``, that have a result other than not applicable and about no
    resource. A runtime check lists no event, so its rows say which assertions have one."""
    rows = record_rows(car) if stage is Stage.RUNTIME else None
    if rows is not None:
        return {
            f"{row.assertion.id}@{row.assertion.version}"
            for row in rows
            for outcome in row.outcomes
            if not outcome.about_a_resource and outcome.status != "not_applicable"
        }
    return {
        f"{event.assertion.id}@{event.assertion.version}"
        for event in car.events_if_listed
        if event.evaluation.stage is stage and event.evaluation.status != "not_applicable"
    }


def assertions_the_events_name(car: CAR, stage: Stage) -> set[tuple[str, str, str]]:
    """The assertions of ``stage`` as (id, version, digest): those of the events, or of the rows of a runtime check. A
    post-verify result that settles a postponed check belongs to the plan stage's rule, so it is left out."""
    rows = record_rows(car) if stage is Stage.RUNTIME else None
    if rows is not None:
        return {(row.assertion.id, row.assertion.version, row.assertion.digest) for row in rows}
    return {
        (event.assertion.id, event.assertion.version, event.assertion.digest)
        for event in car.events_if_listed
        if event.evaluation.stage is stage and not settles_a_postponed_check(event)
    }
