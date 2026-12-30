"""The contract's words for a period report, which an audit package gives beside its population table."""

from __future__ import annotations

from collections.abc import Iterable

from iltero_schemas.display import DISPLAY_WORDS

from iltero.assurance.car.report.display import audit_package_does_not_show, compliance_sentence, filled
from iltero.core.exceptions import EvaluatorError


def period_report_heading(server: str, period_start: str, period_end: str) -> str:
    """The heading of a period report: the server and the period it covers."""
    values = {"server": server, "period_start": period_start, "period_end": period_end}
    return filled(DISPLAY_WORDS.period_report.heading, values)


def unsigned_period_report_heading(server: str, period_start: str, period_end: str) -> str:
    """The heading of the period report of an unsigned package: the server it names and the period it names."""
    values = {"server": server, "period_start": period_start, "period_end": period_end}
    return filled(DISPLAY_WORDS.period_report.unsigned_heading, values)


def period_report_nothing_signed() -> str:
    """Said when no run statement and no run list of an unsigned package verified."""
    return filled(DISPLAY_WORDS.period_report.nothing_signed, {})


def unsigned_audit_package_not_signed(package_id: str, issued_at: str) -> str:
    """The sentence that says an audit package is not signed."""
    return filled(DISPLAY_WORDS.unsigned_audit_package.not_signed, {"package_id": package_id, "issued_at": issued_at})


def unsigned_audit_package_checks() -> str:
    """What reading an unsigned audit package checks."""
    return filled(DISPLAY_WORDS.unsigned_audit_package.checks, {})


def unsigned_audit_package_does_not_show() -> list[str]:
    """What an unsigned audit package does not show, one sentence each, in the contract's order."""
    return [filled(entry, {}) for entry in DISPLAY_WORDS.unsigned_audit_package.does_not_show]


def period_report_summary(runs: int, records_in_package: int, records_read: int) -> str:
    """How many runs and records the package holds, and how many records were read."""
    values = {"runs": str(runs), "records_in_package": str(records_in_package), "records_read": str(records_read)}
    return filled(DISPLAY_WORDS.period_report.summary, values)


def period_report_gap(key: str, count: str) -> str:
    """The sentence for one kind of gap, with how many were found, or the words that say the count is not known."""
    return filled(DISPLAY_WORDS.period_report.gaps[key], {"count": count})


def period_report_no_gaps() -> str:
    """Said when none of the gaps a period report looks for was found."""
    return filled(DISPLAY_WORDS.period_report.no_gaps, {})


def period_report_exceptions_used(count: int) -> str:
    """How many exceptions the server served that the counted records used."""
    return filled(DISPLAY_WORDS.period_report.exceptions_used, {"count": str(count)})


def period_report_project_exceptions_files(count: int) -> str:
    """How many project exceptions files the counted records used."""
    return filled(DISPLAY_WORDS.period_report.project_exceptions_files, {"count": str(count)})


def period_report_does_not_show() -> list[str]:
    """What a period report leaves out, one sentence each, in the contract's order."""
    return [filled(entry, {}) for entry in DISPLAY_WORDS.period_report.does_not_show]


def no_trust_level_word() -> str:
    """The word for a record no verification report gave a trust level."""
    return DISPLAY_WORDS.period_report.not_assigned.word


def evidence_status_word(status: str) -> str:
    """The word for a record's evidence status."""
    return DISPLAY_WORDS.evidence_statuses[status].word


def disclaimer_sentences(paths: Iterable[str]) -> list[str]:
    """The sentences the contract's disclaimer ``paths`` name, in the order of the paths."""
    sentences = {
        "always_shown.compliance": lambda: [compliance_sentence()],
        "audit_package.does_not_show": audit_package_does_not_show,
        "unsigned_audit_package.does_not_show": unsigned_audit_package_does_not_show,
        "period_report.nothing_signed": lambda: [period_report_nothing_signed()],
        "period_report.does_not_show": period_report_does_not_show,
    }
    found: list[str] = []
    for path in paths:
        if path not in sentences:
            raise EvaluatorError(f"a period report names a disclaimer this CLI does not know: {path}")
        found.extend(sentences[path]())
    return found
