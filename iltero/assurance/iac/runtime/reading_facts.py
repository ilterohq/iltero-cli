"""The facts a report gives about the reading a runtime check used: how old it was, which scanner version wrote it
and which versions the mappings allow, and how many of its findings the stage read or could not read.

Every number comes from the record or from the files it keeps. A count the record does not hold is shown as not
counted, never as none.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.fields import NANOSECONDS_PER_SECOND, nanoseconds_between
from iltero_schemas.models.iac.scanner_check_mapping import ScannerCheckMapping, constraint_met
from iltero_schemas.models.iac.scanner_observations import ScannerObservations

from iltero.assurance.car.loaded_record import Record
from iltero.assurance.car.report.text import plain
from iltero.assurance.iac.runtime.kept_files import ReadingFiles
from iltero.assurance.iac.runtime.reading import reading_is_empty
from iltero.assurance.run.explain import plural

# How long a reading may be before the report warns about it, in seconds. It is a reading aid. The contract measures
# its own limit of six hours from the moment the stage's token was issued, and this report measures from the moment the
# stage recorded, so the two can differ.
OLD_READING_SECONDS: Final = 6 * 60 * 60
_SECONDS_PER_MINUTE: Final = 60
_SECONDS_PER_HOUR: Final = 3600
NOT_COUNTED: Final = "not counted, because the record keeps no readable observations"


def _duration(seconds: int) -> str:
    """A length of time as its two largest parts that are not zero, such as "3 hours 5 minutes"."""
    hours, rest = divmod(seconds, _SECONDS_PER_HOUR)
    minutes, left = divmod(rest, _SECONDS_PER_MINUTE)
    parts = [
        plural(count, one, many)
        for count, one, many in ((hours, "hour", "hours"), (minutes, "minute", "minutes"), (left, "second", "seconds"))
        if count
    ]
    return " ".join(parts[:2]) or plural(0, "second", "seconds")


def reading_age(read_at: str | None, stage_ran_at: str) -> str:
    """How old the reading was when the stage ran, with a warning when it is older than ``OLD_READING_SECONDS``."""
    if read_at is None:
        return "Not known. The reading gives no time."
    nanoseconds = nanoseconds_between(read_at, stage_ran_at)
    if nanoseconds < 0:
        return f"The reading is dated {_duration(-nanoseconds // NANOSECONDS_PER_SECOND)} after the stage ran."
    # A part of a second counts as a whole one, so a reading just over the limit never reads as exactly the limit.
    age = _duration(-(-nanoseconds // NANOSECONDS_PER_SECOND))
    if nanoseconds > OLD_READING_SECONDS * NANOSECONDS_PER_SECOND:
        limit = _duration(OLD_READING_SECONDS)
        return f"{age}. WARNING: this is older than {limit}, so the reading may not show what is deployed now."
    return age


def allowed_ranges(mappings: Sequence[ScannerCheckMapping], tool: str) -> list[str]:
    """The version ranges ``mappings`` allow for ``tool`` at the runtime stage, sorted, each once."""
    return sorted(
        {
            checks.tool_version_constraint
            for mapping in mappings
            for each in mapping.spec.assertion_mappings
            for checks in each.scanner_checks
            if checks.tool == tool and checks.stage.value == Stage.RUNTIME.value
        }
    )


def _ranges_row(files: ReadingFiles, tool: str, version: str) -> str:
    ranges = allowed_ranges(files.mappings, tool)
    text = "; ".join(
        f"{plain(each)}{'' if constraint_met(each, version) else ' (this version is outside it)'}" for each in ranges
    )
    missing = files.mappings_applied - len(files.mappings)
    if not missing:
        return text or "None. No applied mapping names this scanner at the runtime stage."
    lost = f"{plural(missing, 'applied mapping is', 'applied mappings are')} missing, altered or unreadable"
    shown = f"{text}. " if text else ""
    return f"{shown}Not readable in full: {lost}, so other ranges may apply."


def _findings(record: Record, observations: list[ScannerObservations] | None) -> str:
    scanners = record.car.stages[Stage.RUNTIME].scanners
    reports = [] if scanners is None else scanners.reports
    read = sum(each.results_read for each in reports)
    hidden = sum(each.malformed_results + each.redacted_results for each in reports)
    other = sum(each.results_about_other_inputs for each in reports)
    counts = f"{read} read, {hidden} hidden by redaction or unreadable"
    counts += f", {other} about other inputs" if other else ""
    if observations is None:
        return f"{counts}. The counts of findings with no mapped check and about an account are {NOT_COUNTED}."
    unmapped = sum(each.results_of_unmapped_checks for each in observations)
    about_an_account = sum(each.results_about_an_account_or_region for each in observations)
    return f"{counts}, {unmapped} had no mapped check, {about_an_account} about an account or a region"


def reading_rows(record: Record, change: IacRuntimeCheck, files: ReadingFiles) -> tuple[tuple[str, str], ...]:
    """The rows about the reading: its age when the stage ran, the scanner version and the versions the mappings
    allow, and the findings the stage read or could not read."""
    stage = record.car.stages[Stage.RUNTIME]
    age = ("Age of the reading when the stage ran", reading_age(change.read_at, stage.observed_at))
    scanners = stage.scanners
    if reading_is_empty(record.car) or scanners is None or not scanners.reports:
        return (age,)
    report = scanners.reports[0]
    return (
        age,
        ("Scanner version", f"{plain(report.tool)} {plain(report.tool_version)}"),
        ("Versions the mappings allow", _ranges_row(files, report.tool, report.tool_version)),
        ("Findings of the report", _findings(record, files.observations)),
    )
