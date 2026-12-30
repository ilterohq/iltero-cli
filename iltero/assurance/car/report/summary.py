"""A short Markdown summary of a record, for a CI job summary or a pull request comment.

The summary is built from the same report as the full report, so it says the same thing in fewer words. It opens
with the verification state, the verdict and the counts of evaluations, and it ends with the notice that integrity is
not authorization. None of those lines is ever cut. Between them it lists the evaluations that did not pass, not met
first. A list that would pass the size cap is cut after a whole item and says how many items it left out. Every value
from the record is written with the report's own Markdown escaping.
"""

from __future__ import annotations

from typing import Final

from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.coverage_gaps import SETTINGS_MATCHED_BY_INFERENCE, CountGap
from iltero_schemas.models.common.verdicts import stage_scanner_requirements, stage_verdicts

from iltero.assurance.car.loaded_record import Record
from iltero.assurance.car.record_evaluations import (
    failed_and_undecided_totals,
    listed_runtime_events,
    partial_list_sentence,
)
from iltero.assurance.car.report.collect import INTEGRITY_IS_NOT_AUTHORIZATION
from iltero.assurance.car.report.display import status_word
from iltero.assurance.car.report.markdown import code, escape
from iltero.assurance.car.report.model import UNDECIDED, Report
from iltero.assurance.car.report.postponed import UNDECIDED_STATUSES, is_postponed, undecided_count
from iltero.assurance.car.report.words import ordered, stage_name
from iltero.assurance.run.explain import inferred_sentence, plural
from iltero.assurance.run.findings import FAIL, Finding
from iltero.core.exceptions import EvaluatorError

# The most characters a summary holds. GitHub refuses a pull request comment of more than 65,536 characters, and this
# leaves room under it.
SUMMARY_CHARACTER_CAP: Final = 60_000
VERIFIED = "The record passed verification."
NOT_EVIDENCE = (
    f"This summary is plain text, not evidence. Run {code('iltero record verify')} on the record to check it."
)
FULL_REPORT = f"{code('iltero record report')} writes the full report."
UNDECIDED_LABEL = "Could not be decided"
# The words for a result status in a record's counts of results.
PASSED: Final = "pass"
NOT_MET: Final = "fail"

Entry = tuple[str, Finding]


def _item(stage: str, finding: Finding) -> str:
    failed = finding.status == FAIL
    word = status_word(NOT_MET) if failed else UNDECIDED_LABEL
    line = f"- {'✗' if failed else '?'} {word} at the {escape(stage.lower())} stage: {escape(finding.title)} "
    line += f"({code(finding.assertion_id)}) on {code(finding.subject)}"
    return line if failed else f"{line}. {escape(' '.join(finding.why))}"


def _left_out(count: int, *, in_files: bool) -> str:
    where = "the evaluation files" if in_files else "the full report"
    return f"{plural(count, 'more evaluation is', 'more evaluations are')} in {where}."


def _combined(report: Report, record: Record) -> tuple[list[Entry], list[Entry]]:
    """The evaluations that did not pass, one for each stage, assertion and subject.

    Several evaluators may judge one assertion about one subject, and the stage combines them into one result. Each
    item shows the result of the evaluator that decided it. When several evaluators reached the combined result, it
    is the first of them by name. For a record that verifies, these are the evaluations the record's counts hold. A
    postponed check has no finding in the report, so it is left out. Any other result without a finding is a fault
    of this build.
    """
    findings = {
        (stage, finding.assertion_id, finding.subject_key, finding.engine, finding.status): (stage, finding)
        for stage, finding in report.findings()
    }
    car = record.car
    failed: list[Entry] = []
    undecided: list[Entry] = []
    for stage in ordered(car):
        name = stage_name(stage)
        here = [
            event for event in [*car.events_if_listed, *listed_runtime_events(car)] if event.evaluation.stage is stage
        ]
        verdicts = stage_verdicts(here, scanner_requirements=stage_scanner_requirements(car.stages[stage]))
        for (assertion, subject), verdict in verdicts.items():
            if verdict.status == FAIL:
                target = failed
            elif verdict.status in UNDECIDED_STATUSES:
                target = undecided
            else:
                continue
            engine = verdict.decided_by[0]
            entry = findings.get((name, assertion, subject, engine, verdict.status))
            if entry is not None:
                target.append(entry)
            elif not any(
                is_postponed(car, event)
                for event in here
                if (event.assertion.id, event.subject.key, event.engine) == (assertion, subject, engine)
            ):
                raise EvaluatorError(f"the {name.lower()} stage's result for {assertion} has no finding in the report")
    return failed, undecided


def _counts(car: CAR) -> tuple[int, int, int]:
    """Not met, could not be decided, and met, from the record's own counts, as the full report's table shows them."""
    stages = car.stages.values()
    return (
        sum(entry.coverage.status_counts[NOT_MET] for entry in stages),
        sum(undecided_count(entry) for entry in stages),
        sum(entry.coverage.status_counts[PASSED] for entry in stages),
    )


def _fit(lists: list[tuple[str, list[Entry]]], room: int) -> tuple[list[str], int]:
    """The lines of as many whole items as ``room`` characters hold, and how many items that is."""
    body: list[str] = []
    shown = 0
    for heading, entries in lists:
        if not entries:
            continue
        # The heading and a blank line, then the items, then a blank line, each with its line break.
        cost = len(heading) + 1 + 1 + 1
        taken: list[str] = []
        for stage, finding in entries:
            line = _item(stage, finding)
            if cost + len(line) + 1 > room:
                break
            cost += len(line) + 1
            taken.append(line)
        if not taken:
            break
        body.extend([heading, "", *taken, ""])
        room -= cost
        shown += len(taken)
        if len(taken) < len(entries):
            break
    return body, shown


def render_summary(report: Report, record: Record) -> str:
    """The summary of a record, whether or not it verified, with at most ``SUMMARY_CHARACTER_CAP`` characters."""
    failed, undecided = _combined(report, record)
    return assemble_summary(report, record.car, failed, undecided)


def assemble_summary(report: Report, car: CAR, failed: list[Entry], undecided: list[Entry]) -> str:
    """The summary of ``report``, listing the ``failed`` and ``undecided`` evaluations, each with its stage's name.

    A runtime check's record lists only some of its evaluations that did not pass. The headings and the line for what
    was left out then count from its rows, and the sentence that says the list is partial is never cut.
    """
    mark = "?" if report.undecided else "✗"
    state = f"## {mark} {escape(report.failed_because[0])}" if report.failed_because else f"## ✓ {VERIFIED}"
    not_met, not_decided, met = _counts(car)
    counts = f"{status_word(NOT_MET)}: {not_met}. {UNDECIDED_LABEL}: {not_decided}. {status_word(PASSED)}: {met}."
    head = [state, "", f"**{escape(report.title)}**", "", escape(report.status), "", f"**{counts}**", ""]
    inferred = sum(
        gap.count
        for entry in car.stages.values()
        for gap in entry.coverage.gaps
        if isinstance(gap, CountGap) and gap.kind == SETTINGS_MATCHED_BY_INFERENCE
    )
    if inferred:
        head += [escape(inferred_sentence(inferred)), ""]
    partial = partial_list_sentence(car)
    tail = [escape(INTEGRITY_IS_NOT_AUTHORIZATION), "", NOT_EVIDENCE, "", FULL_REPORT]
    if partial is not None:
        tail = [escape(partial), "", *tail]
    rows_total = failed_and_undecided_totals(car) if partial is not None else None
    failed_total, undecided_total = rows_total if rows_total is not None else (len(failed), len(undecided))
    lists = [
        (f"### ✗ {plural(failed_total, 'evaluation', 'evaluations')} did not pass", failed),
        (f"### ? {plural(undecided_total, *UNDECIDED)}", undecided),
    ]
    all_found = failed_total + undecided_total
    # The lines that are never cut, with the line break that ends the document.
    room = SUMMARY_CHARACTER_CAP - len("\n".join([*head, *tail])) - 1
    body, shown = _fit(lists, room)
    if shown < all_found:
        # Room for the line that says how many items were left out, and the blank line after it.
        body, shown = _fit(lists, room - len(_left_out(all_found, in_files=rows_total is not None)) - 2)
        body.extend([_left_out(all_found - shown, in_files=rows_total is not None), ""])
    return "\n".join([*head, *body, *tail]) + "\n"
