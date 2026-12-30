"""The scanner lines of a report: which scanner reports a stage used, how they were read, and what they left out.

Each line states what the record states, in plain words, so a reader sees which scanners backed a verdict and which
results they could not read.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Final

from iltero_schemas.models.common.car import CAR, StageRecord
from iltero_schemas.models.common.scanners import ScannerRequirement
from iltero_schemas.models.common.served_exceptions import ServedExceptionsUsed
from iltero_schemas.models.iac.resource_exceptions import ExceptedResourceFailure
from iltero_schemas.models.iac.runtime_record_rows import row_events
from iltero_schemas.models.iac.stage_scanners import ScannerReport
from iltero_schemas.models.image.vulnerability_exceptions import ExceptedFindingsFailure

from iltero.assurance.car.report.words import (
    REDACTION_REASONS,
    engine_name,
    ordered,
    scanner_group_words,
    stage_name,
)
from iltero.assurance.run.explain import plural

# Where the record says a scanner check mapping came from, by its origin, as the report names it.
_MAPPING_SOURCES: Final = {
    "shipped": "shipped with Iltero",
    "file": "the project's own, from {file_path}",
    "served": "sent by the server that opened the run",
}


def _result_counts(report: ScannerReport) -> list[tuple[int, str]]:
    """The results of a report that the stage did not read, each count with the short word that names its cause."""
    return [
        (report.malformed_results, "unreadable"),
        (report.redacted_results, "hidden by redaction"),
        (report.results_about_other_inputs, "about other inputs"),
    ]


def _count_suffix(count: int, word: str) -> str:
    return f", {count} {word}" if count else ""


def scanner_lines(car: CAR) -> list[str]:
    """One line for each scanner report a stage used: the tool, its version, whether the run requires it, and the
    results read from it.

    A result the CLI could not read, for example because a redaction marker stands where it needs a value, is counted
    too, so a report that lost results does not look complete.
    """
    return [
        f"{stage_name(stage)} stage: {report.tool} {report.tool_version}"
        + _required_mark(report.tool, scanners.scanner_requirements)
        + f", {plural(report.results_read, 'result', 'results')} read"
        + "".join(_count_suffix(count, word) for count, word in _result_counts(report))
        + _hidden_in(report)
        for stage in ordered(car)
        if (scanners := car.stages[stage].scanners) is not None
        for report in scanners.reports
    ]


def scanner_setup_lines(car: CAR) -> list[str]:
    """What each stage read its scanner reports with: the scanner check mappings, the project's exceptions file, and any
    scanner the run requires whose checks have no result in the record. Also the exceptions the server served a stage,
    and each failure one of them covers."""
    lines: list[str] = []
    for stage in ordered(car):
        lines.extend(_served_exception_lines(stage_name(stage), car.stages[stage].served_exceptions))
        scanners = car.stages[stage].scanners
        if scanners is None:
            continue
        name = stage_name(stage)
        for applied in scanners.scanner_check_mappings:
            source = _MAPPING_SOURCES[applied.origin].format(file_path=applied.file_path)
            lines.append(
                f"{name} stage: scanner check mapping {applied.id} {applied.version} ({source}), mapping "
                f"{plural(applied.assertions_mapped, 'assertion', 'assertions')}"
            )
        if scanners.local_exceptions is not None:
            used = scanners.local_exceptions
            lines.append(f"{name} stage: the project's exceptions file {used.file_path}, digest {used.digest}")
        engines = {
            event.engine for event in [*car.events_if_listed, *row_events(car)] if event.evaluation.stage is stage
        }
        lines.extend(
            f"{name} stage: the run requires {scanner_group_words(group.any_of)}, but no assertion in this record "
            "was decided with "
            + ("it" if len(group.any_of) == 1 else "any of them")
            + ". Either no scanner check mapping names their checks, or no assertion mapped to them applied to a "
            "resource."
            for group in scanners.scanner_requirements
            if not set(group.any_of) & engines
        )
    return lines


def _served_exception_lines(name: str, used: ServedExceptionsUsed | None) -> list[str]:
    """The exceptions the server served a stage, by the digest of the stage's copy, and each failure they cover."""
    if used is None:
        return []
    lines = [
        f"{name} stage: the exceptions the server sent, digest {used.digest}, cover "
        f"{plural(len(used.excepted_failures), 'failed result', 'failed results')}"
    ]
    lines.extend(_excepted_failure_line(name, failure) for failure in used.excepted_failures)
    return lines


def _excepted_failure_line(name: str, failure: ExceptedResourceFailure | ExceptedFindingsFailure) -> str:
    """One failure the served exceptions cover: a resource's, by its exception, or a check of findings, every one of
    whose findings an exception covers."""
    checked = f"{failure.assertion.id} {failure.assertion.version}"
    if isinstance(failure, ExceptedResourceFailure):
        return (
            f"{name} stage: exception {failure.exception_id} covers the failure of {checked} for "
            f"{failure.resource.value} ({engine_name(failure.engine)})"
        )
    count = len(failure.excepted_findings)
    findings = "its 1 finding" if count == 1 else f"all {count} of its findings"
    return f"{name} stage: exceptions cover the failure of {checked}, for {findings} ({engine_name(failure.engine)})"


def _required_mark(tool: str, requirements: Iterable[ScannerRequirement]) -> str:
    """How a report line says the run requires its scanner: alone, as one of a group, or not at all."""
    groups = [each.any_of for each in requirements if tool in each.any_of]
    if not groups:
        return ""
    return " (required)" if any(len(group) == 1 for group in groups) else " (required, one of a group)"


def _hidden_in(report: ScannerReport) -> str:
    """What the CLI hid in a kept scanner report, by reason, or nothing when it hid nothing."""
    if not report.redacted_values:
        return ""
    count = sum(report.redacted_values.values())
    # A record from another writer may give a reason this CLI does not name, so it still reads as words.
    reasons = "; ".join(REDACTION_REASONS.get(reason, reason.replace("_", " ")) for reason in report.redacted_values)
    return f", {plural(count, 'value', 'values')} the CLI hid ({reasons})"


def incomplete_reports(entry: StageRecord, name: str) -> list[str]:
    """One sentence for each scanner report of the stage ``entry`` that the stage could not read in full.

    Such a report leaves undecided every resource it would otherwise call passed by its silence, so a reader learns
    why those verdicts are unknown.
    """
    scanners = entry.scanners
    if scanners is None:
        return []
    found = []
    for report in scanners.reports:
        parts = []
        if report.malformed_results:
            parts.append(f"It holds {plural(report.malformed_results, 'result', 'results')} the stage could not read.")
        if report.redacted_results:
            parts.append(
                f"It holds {plural(report.redacted_results, 'result', 'results')} the stage could not read because "
                "the CLI hid a value in them."
            )
        if report.results_about_other_inputs:
            parts.append(
                f"It holds {plural(report.results_about_other_inputs, 'result', 'results')} about inputs that no "
                "scanner check of the run reads."
            )
        if report.tool_parsing_errors:
            parts.append(f"{report.tool} could not parse {plural(report.tool_parsing_errors, 'file', 'files')}.")
        if report.results_not_listed:
            parts.append(
                f"Its summary counts {plural(report.results_not_listed, 'result', 'results')} the report does not list."
            )
        if parts:
            found.append(
                f"The {name} stage could not read the {report.tool} report in full. {' '.join(parts)} So "
                f"{report.tool}'s verdict is unknown for every resource the report does not fail."
            )
    return found
