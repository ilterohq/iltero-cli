"""Showing the period report of an audit package, and the files written beside it, as text and as JSON.

The words come from the contract. The text shows what the report counts and what it found. The JSON holds the report's
facts, the same document ``period-report.json`` holds.
"""

from __future__ import annotations

from typing import Any, Final

from iltero_schemas.audit_package import PERIOD_REPORT_GAPS, RecordCount

from iltero.assurance.car.audit_package.package_files import OutputsWritten
from iltero.assurance.car.audit_package.period import PackageOutputs
from iltero.assurance.car.report.display import trust_level_label, trust_reason, verdict_word
from iltero.assurance.car.report.display_period import (
    evidence_status_word,
    no_trust_level_word,
    period_report_exceptions_used,
    period_report_gap,
    period_report_heading,
    period_report_no_gaps,
    period_report_project_exceptions_files,
    period_report_summary,
    unsigned_period_report_heading,
)
from iltero.assurance.run.explain import plural
from iltero.core.console import print_error, print_info, print_styled

# The most entries of one kind that the text lists. The JSON lists every one.
MOST_LISTED: Final = 20
# The most records the text names on the line of one exception, so the line is not longer than the console shows.
MOST_NAMED: Final = 5
# What the text says for a count the report cannot give, because the month it is counted in was not checked.
_NOT_KNOWN: Final = "not known"


def _count_line(count: RecordCount) -> str:
    why = trust_reason(count.trust_level, count.trust_level_reason, after_dash=True, one_line=True)
    level = f"{trust_level_label(count.trust_level)} ({why})"
    words = f"{verdict_word(count.verdict)}, {evidence_status_word(count.evidence_status)}, {level}"
    return f"{words}: {plural(count.records, 'record', 'records')}"


def _gap_count(key: str, entries: list[dict[str, Any]]) -> str:
    """How many the gap's sentence counts: each entry, the problems an entry stands for, or a count not known."""
    if key == "run_list_problems":
        return str(sum(entry["count"] for entry in entries))
    if key == "runs_open_after_the_period":
        count = entries[0]["count"]
        return _NOT_KNOWN if count is None else str(count)
    return str(len(entries))


def _entry_line(key: str, entry: dict[str, Any]) -> str:
    """One entry of a gap, as its codes and values. A record that was not checked has no trust level, which the line
    says in the contract's word."""
    parts = [
        f"{name} {_NOT_KNOWN if value is None else ', '.join(value) if isinstance(value, list) else value}"
        for name, value in entry.items()
    ]
    if key == "records_not_checked":
        parts.append(no_trust_level_word())
    return "- " + ", ".join(parts)


def _listed(lines: list[str], *, indent: int) -> None:
    """The first ``MOST_LISTED`` of ``lines``, and how many more there are, which the JSON output lists."""
    for line in lines[:MOST_LISTED]:
        print_styled(line, indent=indent)
    if len(lines) > MOST_LISTED:
        print_styled(f"and {len(lines) - MOST_LISTED} more. The JSON output lists them all.", indent=indent)


def _gap_lines(document: dict[str, Any]) -> None:
    gaps = document["gaps"]
    found = False
    for key in PERIOD_REPORT_GAPS:
        entries = gaps[key]
        if not entries:
            continue
        found = True
        print_styled(period_report_gap(key, _gap_count(key, entries)), indent=2)
        _listed([_entry_line(key, entry) for entry in entries], indent=4)
    if not found:
        print_styled(period_report_no_gaps(), indent=2)


def _record_names(each: dict[str, Any]) -> str:
    """How many records an entry has, and the first ``MOST_NAMED`` of them. The count comes first because the console
    cuts a long line at its end."""
    records = each["records"]
    names = ", ".join(f"{ref['run_id']}/{ref['unit']}" for ref in records[:MOST_NAMED])
    more = len(records) - MOST_NAMED
    counted = f"{plural(len(records), 'record', 'records')}: {names}"
    return counted if more <= 0 else f"{counted} and {more} more"


def _exception_lines(document: dict[str, Any]) -> None:
    """Both exceptions counts, also at zero, each with the first of its entries."""
    used = document["exceptions_used"]
    served = used["served"]
    print_styled(period_report_exceptions_used(len(served)), indent=2)
    _listed(
        [
            f"- {each['exception_id']}, "
            f"{plural(each['excepted_failures'], 'excepted failure', 'excepted failures')}, in {_record_names(each)}"
            for each in served
        ],
        indent=4,
    )
    files = used["project_exceptions_files"]
    print_styled(period_report_project_exceptions_files(len(files)), indent=2)
    _listed([f"- {each['digest']}, in {_record_names(each)}" for each in files], indent=4)


def render_period_report_text(outputs: PackageOutputs) -> None:
    """The period report: the package and the period, how many runs and records, what the counted records came to, the
    exceptions they used, and each kind of gap found. A record is counted when it was checked with no problem, in a run
    that holds."""
    facts = outputs.period_report
    document = outputs.period_report_document()
    package = facts.package
    print_info("Period report")
    heading = period_report_heading if package["signed"] else unsigned_period_report_heading
    print_styled(heading(str(package["server"]), str(package["period_start"]), str(package["period_end"])), indent=2)
    print_styled(period_report_summary(facts.runs_in_package, facts.records_in_package, facts.records_read), indent=2)
    print_styled(f"Records counted: {outputs.records_counted}", indent=2)
    for count in facts.counts:
        print_styled(_count_line(count), indent=2)
    _exception_lines(document)
    _gap_lines(document)


def render_files_written_text(written: OutputsWritten | None) -> None:
    """The files written to ``--out`` with the sha256 digest of each, and why the rest were not, when they were not."""
    if written is None:
        return
    print_info("Files written")
    for file in written.files:
        print_styled(f"{file.path} (sha256 {file.sha256})", indent=2)
    if written.refusal is not None:
        print_error(written.refusal)


def files_written_json(written: OutputsWritten | None) -> list[dict[str, str]]:
    """The files written, each with its path and the sha256 digest of its bytes as hexadecimal."""
    if written is None:
        return []
    return [{"path": str(file.path), "sha256": file.sha256} for file in written.files]
