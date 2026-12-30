"""The first three sections of a report: what change was evaluated, what was checked, and what happened.

Each reads the record through the contract's own model, and states the
record's facts as the record states them. Wording shared with ``record verify``
comes from the same functions, so the two never disagree.
"""

from __future__ import annotations

import dataclasses
from collections import Counter
from typing import Any

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.coverage import STATUSES, every_required_check_made
from iltero_schemas.models.common.event import AssuranceEvent

from iltero.assurance.car.attribution import ci_job
from iltero.assurance.car.clock import clock_words
from iltero.assurance.car.commit_review import commit_review_line
from iltero.assurance.car.completeness import authorization
from iltero.assurance.car.loaded_record import Record
from iltero.assurance.car.postponed import postponed_checks
from iltero.assurance.car.record_evaluations import (
    assertions_with_a_result_about_no_resource,
    executor_document,
    partial_list_sentence,
    stage_results,
)
from iltero.assurance.car.report.activities.registry import activity_report
from iltero.assurance.car.report.assertions import StageAssertions
from iltero.assurance.car.report.display import status_word
from iltero.assurance.car.report.environment import environment_rows
from iltero.assurance.car.report.model import Block, Facts, FindingList, Items, Paragraph, Section, Table
from iltero.assurance.car.report.postponed import QUESTION as POSTPONED_QUESTION
from iltero.assurance.car.report.postponed import is_postponed
from iltero.assurance.car.report.rechecked import stage_code
from iltero.assurance.car.report.scanners import scanner_lines, scanner_setup_lines
from iltero.assurance.car.report.text import NOT_RECORDED, plain
from iltero.assurance.car.report.words import (
    EXCLUSIONS,
    EXECUTOR_PROVIDERS,
    EXECUTOR_TYPES,
    RUN_OPENED_BY,
    SUBJECTS_COUNTED_FROM,
    ordered,
    shown_address,
    stage_name,
    verdict_words,
    words,
)
from iltero.assurance.car.vulnerability_notes import NOTES_HEADING, VulnerabilityNotes
from iltero.assurance.run.enforcement import ADVISORY, blocking_checks
from iltero.assurance.run.explain import plural
from iltero.assurance.run.findings import Finding, findings_from
from iltero.core.exit_codes import ExitCode

AS_STATED = "As the record states it. The record is not signed, so these are its writer's own statements."


# What the report says of a stage that ran in advisory mode, and how a gate's verdict names that mode.
ADVISORY_STAGE = (
    "The {stage} stage ran in advisory mode, so the CLI did not fail the step on its failed or undecided checks."
)
# Said when a stage ran in advisory mode but a check advisory mode never waives kept the step from passing. ``{checks}``
# names those checks.
ADVISORY_BLOCKED = (
    "The {stage} stage ran in advisory mode, but the CLI failed the step. Advisory mode does not waive the checks "
    "the stage lists in checks_enforced_in_advisory_mode. At least one of them did not pass or apply: {checks}."
)
IN_ADVISORY_MODE = " in advisory mode, so the CLI did not fail the step"
FAILS_THE_STEP = ", which fails the step"
WHO_ALLOWED = "The record does not show who allowed the deployment to go ahead."
# The record names no retention, so the report says so rather than leaving the row out.
NO_RETENTION = "The record does not say how long it is kept."
# What the checked section says when no stage used a scanner report.
NO_SCANNER_REPORT = "No scanner report was used."
# Whether a stage's own run passed its step, as the table of stages says it.
STEP_PASSES = "passed"
STEP_FAILS = "failed"


def _part(document: dict[str, Any], key: str) -> dict[str, Any]:
    """One nested part of an event, such as its provenance, or nothing when the event has none."""
    value = document.get(key)
    return value if isinstance(value, dict) else {}


def _executor(record: Record) -> str:
    executor = executor_document(record)
    if not executor.get("type"):
        return NOT_RECORDED
    run = f", run {executor['ci_run_id']}" if executor.get("ci_run_id") else ""
    who, where = words(EXECUTOR_TYPES, str(executor["type"])), words(EXECUTOR_PROVIDERS, str(executor.get("provider")))
    return f"{who}, on {where}{run}"


def change_section(record: Record) -> Section:
    car, activity = record.car, activity_report(record.car)
    source = car.subject.source
    scope = car.coverage.subjects_in_scope
    rows = (
        ("Record id", car.metadata.uuid),
        ("Record format", f"{record.document['kind']} ({record.document['apiVersion']})"),
        ("Unit", car.unit),
        ("Environment", car.subject.environment_name or NOT_RECORDED),
        *environment_rows(record),
        ("Repository", source.repository.name if source.repository else NOT_RECORDED),
        ("Version control", source.vcs),
        ("Commit", source.commit.sha),
        ("Ref", f"{source.ref.type} {source.ref.name}" if source.ref else NOT_RECORDED),
        ("Pull request", source.pull_request.id if source.pull_request else NOT_RECORDED),
        *activity.change_rows(record),
        ("Subjects in scope", f"{scope.value}, {words(SUBJECTS_COUNTED_FROM, scope.counted_from)}"),
        ("Run", f"{car.run.id}, {words(RUN_OPENED_BY, car.run.opened_by)}"),
        ("Executed by", _executor(record)),
        ("CI job", ci_job(car)),
        ("Retention", NO_RETENTION),
    )
    facts = Facts(tuple((label, plain(value)) for label, value in rows))
    return Section("What change was evaluated?", (Paragraph(AS_STATED), facts, *activity.change_blocks(record)))


def without_a_subject(car: CAR, stage: Stage) -> list[str]:
    """The assertions that applied to no subject of the stage, by id and version. One whose evaluation names no subject
    because the stage could not find out is undecided, so it is not listed."""
    undecided = assertions_with_a_result_about_no_resource(car, stage)
    counts = car.stages[stage].coverage.subjects_per_assertion
    return [key for key, count in counts.items() if count == 0 and key not in undecided]


def _coverage_items(car: CAR) -> list[str]:
    """What each stage's checks reached, and what they could not see."""
    items: list[str] = []
    for stage in ordered(car):
        coverage = car.stages[stage].coverage
        name = stage_name(stage)
        evaluated, in_scope = coverage.subjects_evaluated, coverage.subjects_in_scope.value
        items.append(f"{name} stage: {evaluated} of {plural(in_scope, 'subject', 'subjects')} checked.")
        if stage is Stage.POST_VERIFY and (settled := len(postponed_checks(car))):
            items.append(
                f"{name} stage: the plan stage postponed {plural(settled, 'check', 'checks')}. "
                f'The section "{POSTPONED_QUESTION}" lists the results.'
            )
        items.extend(
            f"{name} stage: {key.split('@')[0]} applied to no subject in scope."
            for key in without_a_subject(car, stage)
        )
    for excluded in car.coverage.subjects_in_scope.excluded:
        reason = words(EXCLUSIONS, excluded.reason)
        where = f"at position {excluded.plan_index} in the plan"
        items.append(f"{shown_address(excluded.id)}, {where}, was left out of the evaluation: {reason}.")
    return items


def _subjects(car: CAR, stage: Stage, key: str) -> str:
    """How many subjects an assertion applied to at a stage, or that the record does not say."""
    count = car.stages[stage].coverage.subjects_per_assertion.get(key)
    return NOT_RECORDED if count is None else str(count)


def _settled_rows(car: CAR, assertions: dict[Stage, StageAssertions]) -> list[tuple[str, ...]]:
    """A row for each plan-stage assertion post-verify ran again, to settle the checks the plan stage postponed."""
    if Stage.PLAN not in assertions or Stage.POST_VERIFY not in car.stages:
        return []
    subjects = Counter(check.assertion.id for check in postponed_checks(car))
    return [
        (
            stage_name(Stage.POST_VERIFY),
            held.id,
            held.version,
            f"{held.title} (postponed from the plan stage)",
            str(subjects[held.id]),
        )
        for held in assertions[Stage.PLAN].entries
        if held.id in subjects
    ]


def with_reason_note(finding: Finding, notes: VulnerabilityNotes) -> Finding:
    """The finding with the note for its reason, when there is one, right after the sentence for the reason."""
    note = notes.reason_notes.get(finding.reason or "")
    if note is None:
        return finding
    return dataclasses.replace(finding, why=(finding.why[0], plain(note), *finding.why[1:]))


def _scanner_blocks(car: CAR, notes: VulnerabilityNotes) -> list[Block]:
    """The scanner reports the stages used, then the notes beside the vulnerability checks.

    A record that names scans but shows no line of them, because it did not verify, does not say that no scanner report
    was used.
    """
    reports = [*scanner_lines(car), *notes.scan_lines, *scanner_setup_lines(car)]
    blocks: list[Block] = []
    if reports:
        blocks.append(Items(tuple(map(plain, reports))))
    elif not activity_report(car).scan_lines(car):
        blocks.append(Paragraph(NO_SCANNER_REPORT))
    if notes.stage_notes:
        blocks.append(Paragraph(NOTES_HEADING))
        blocks.append(Items(tuple(map(plain, notes.stage_notes))))
    return blocks


def checked_section(
    car: CAR, events: list[dict[str, Any]], assertions: dict[Stage, StageAssertions], notes: VulnerabilityNotes
) -> Section:
    listed: list[tuple[str, ...]] = []
    for stage in ordered(car):
        for entry in assertions[stage].entries:
            subjects = _subjects(car, stage, f"{entry.id}@{entry.version}")
            listed.append((stage_name(stage), entry.id, entry.version, entry.title, subjects))
        if stage is Stage.POST_VERIFY:
            listed.extend(_settled_rows(car, assertions))
    counts = tuple(
        (stage_name(stage), *(str(car.stages[stage].coverage.status_counts[status]) for status in STATUSES))
        for stage in ordered(car)
    )
    blocks: list[Block] = [
        Paragraph(
            "The assertions each stage checked, and how many subjects each one applied to. A subject is what a check "
            "is about: a resource, a change or an image."
        ),
        Table(
            ("Stage", "Assertion", "Version", "Title", "Subjects"),
            tuple(tuple(map(plain, row)) for row in listed),
            (False, True, True, False, False),
        ),
        *_scanner_blocks(car, notes),
        Table(("Stage", *(status_word(status) for status in STATUSES)), counts, (False,) * (len(STATUSES) + 1)),
        Items(tuple(map(plain, _coverage_items(car)))),
    ]
    models = [AssuranceEvent.model_validate(event) for event in events]
    for stage in ordered(car):
        # A postponed check is not a finding of the plan stage: its own section says where it stands.
        stage_events = [
            event
            for event, model in zip(events, models, strict=True)
            if event["evaluation"]["stage"] == stage.value and not is_postponed(car, model)
        ]
        held = assertions[stage]
        about, worded = held.about, held.worded
        if stage is Stage.POST_VERIFY and Stage.PLAN in assertions:
            # Post-verify settles plan-stage checks, which the plan stage's assertions describe.
            about = {**assertions[Stage.PLAN].about, **about}
            worded = worded | assertions[Stage.PLAN].worded
        findings = [with_reason_note(found, notes) for found in findings_from(stage_events, about, worded)]
        if findings:
            # The lines about vulnerability findings belong to the deployment's pre-deploy stage.
            lines = notes.finding_lines if stage is Stage.PRE_DEPLOY else {}
            blocks.append(FindingList(stage_name(stage), tuple(findings), lines))
            partial = partial_list_sentence(car) if stage is Stage.RUNTIME else None
            if partial is not None:
                blocks.append(Paragraph(partial))
    gap = any(not every_required_check_made(car.stages[stage].coverage) for stage in ordered(car))
    if not any(isinstance(block, FindingList) for block in blocks) and not gap:
        blocks.append(Paragraph("No evaluation failed, and none was left undecided."))
    return Section("What was checked?", tuple(blocks))


def advisory_blocked_by(car: CAR, stage: Stage) -> list[str]:
    """The checks that kept advisory mode from waiving the stage, when it ran in advisory mode with a verdict not met.

    The list is empty when the stage was not advisory, when its verdict was met, or when nothing blocked the waiver.
    """
    entry = car.stages[stage]
    if entry.enforcement_mode != ADVISORY or entry.verdict.value == "met":
        return []
    results = stage_results(car, stage)
    return blocking_checks(results, entry.checks_enforced_in_advisory_mode or ())


def waived(car: CAR, stage: Stage) -> bool:
    """Whether the stage's verdict was not met and advisory mode let the step pass anyway."""
    return car.stages[stage].verdict.value != "met" and stage_code(car, stage) == ExitCode.OK


def _gate_reason(car: CAR, stage: Stage) -> str:
    """Why a gate before the deployment did not pass: its verdict, or that it was required to check nothing."""
    entry = car.stages[stage]
    name = stage_name(stage).lower()
    if entry.verdict.value == "met":
        return f"the {name} stage was required to evaluate no assertion{FAILS_THE_STEP}"
    return f"the {name} stage's verdict was {verdict_words(entry.verdict)}" + (
        IN_ADVISORY_MODE if waived(car, stage) else FAILS_THE_STEP
    )


def unapproved_deployment(car: CAR) -> str | None:
    """A sentence when a deployment is recorded after a gate that did not pass, or with no pre-deploy stage.

    A gate in advisory mode counts too: its failure did not stop the pipeline, and a reader must still see it.
    """
    if not activity_report(car).deployed(car):
        return None
    reasons = [
        _gate_reason(car, stage)
        for stage in (Stage.PLAN, Stage.PRE_DEPLOY)
        if stage in car.stages
        and (car.stages[stage].verdict.value != "met" or stage_code(car, stage) is not ExitCode.OK)
    ]
    if Stage.PRE_DEPLOY not in car.stages:
        reasons.append("no pre-deploy stage is recorded")
    if not reasons:
        return None
    # Listed approvals answer who allowed it, so the sentence that says the record does not is left out.
    approved = car.stages.get(Stage.PRE_DEPLOY) is not None and bool(car.stages[Stage.PRE_DEPLOY].listed_approvals)
    return f"A deployment is recorded although {' and '.join(reasons)}." + ("" if approved else f" {WHO_ALLOWED}")


def happened_section(car: CAR) -> Section:
    rows = []
    for stage in ordered(car):
        entry = car.stages[stage]
        rows.append(
            (
                stage_name(stage),
                entry.observed_at,
                clock_words(entry.reference_time),
                verdict_words(entry.verdict),
                STEP_PASSES if stage_code(car, stage) is ExitCode.OK else STEP_FAILS,
                entry.enforcement_mode,
            )
        )
    blocks: list[Block] = [
        Table(
            ("Stage", "Recorded at", "Clock", "Verdict", "Step", "Enforcement mode"),
            tuple(rows),
            (False, True, False, False, False, False),
        ),
        Paragraph(f"Approvals: {authorization(car)}"),
        Paragraph(f"Commit review: {commit_review_line(car)}"),
        *activity_report(car).deployment_blocks(car),
    ]
    blocks.extend(
        Paragraph(ADVISORY_STAGE.format(stage=stage_name(stage).lower()))
        for stage in ordered(car)
        if waived(car, stage)
    )
    blocks.extend(
        Paragraph(ADVISORY_BLOCKED.format(stage=stage_name(stage).lower(), checks=", ".join(checks)))
        for stage, checks in ((stage, advisory_blocked_by(car, stage)) for stage in ordered(car))
        if checks
    )
    warning = unapproved_deployment(car)
    if warning is not None:
        blocks.append(Paragraph(warning))
    return Section("What happened?", tuple(blocks))
