"""The sentences that say what a runtime check of a run found, what it does not cover and what to do next.

The command prints them. None of them names a resource or a cloud account. A list of units is kept apart from its
sentence, so that a long list never cuts the sentence.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from iltero.assurance.iac.runtime.check.run_result import (
    EMPTY_READING_REASON,
    NO_ACCOUNT_REASON,
    NOTHING_TO_CHECK_REASON,
    NOTHING_WAS_CHECKED,
    UNKNOWN_OPENING_UNIT_REASON,
    RunResult,
    UnitResult,
)
from iltero.assurance.run.explain import plural
from iltero.assurance.run.result import RECORD_REPORT_COMMAND, typed
from iltero.core.exit_codes import ExitCode

# A console line is cut at 500 characters, so a list is broken into lines shorter than that.
_LIST_LINE_CHARACTERS: Final = 400

PASSED: Final = "Every required check that applies to this unit passed."
FAILED: Final = "At least one check failed."
FAILED_AND_INCOMPLETE: Final = "The check of this unit is also incomplete."
FAILED_AND_UNDECIDED: Final = "At least one other check could not be decided."
UNDECIDED: Final = "At least one check could not be decided."
INCOMPLETE: Final = "The check of this unit is incomplete."
NO_DOCUMENT: Final = (
    "The unit could not be checked, because the server sent this run no applied identities document for it. That "
    "document ties the unit's resources to their cloud identifiers."
)

ACCEPTED_MEANS: Final = '"Accepted" means that the server took the record. It does not mean that the checks passed.'
PIPELINE_SUPPLIED: Final = (
    "The pipeline supplied the scanner report. The CLI did not run the scanner, and it cannot tell whether the scan "
    "was filtered or incomplete."
)
NO_REPORT_GIVEN: Final = (
    "The pipeline said that the scanner finished and wrote no report. Nothing shows that the scanner ran."
)
READ_AT: Final = "The scanner read the resources at {read_at}, by the report's own time."
UNITS_MAY_BE_MISSING: Final = (
    "The server has no list of the stack's current units. It knows only the units it holds an applied identities "
    "document for, so this result may leave out other units. Compare the units of this result with the units of your "
    "project."
)
OUTPUT_NOT_WRITTEN: Final = "Part of the output could not be written."
NO_RECORD: Final = "No record was written for these units:"
DECLARED_NOT_COVERED: Final = (
    "The project declares these units, but the run does not cover them, so they were not checked:"
)
NO_LONGER_CURRENT: Final = (
    "The server holds applied identities documents for units that are no longer in the units file. They were not "
    "checked:"
)
NOT_ALL_CHECKED: Final = (
    "If the run is still open, do not close it yet. The CLI cannot confirm that every record was sent and checked. "
    "The Record line of each unit says what happened."
)
ENDED_EARLY: Final = (
    "The check of run {run_id} ended early. Records it sent may still be accepted. Do not close the run before you "
    "know what became of them."
)
ENDED_BEFORE_SENDING: Final = "The check of run {run_id} ended early. No file and no record was sent to the server."

# For each reason the contract gives for a resource matched to no unit: what to say of one, and of several.
UNMATCHED_SENTENCES: Final[dict[str, tuple[str, str]]] = {
    "no_applied_identities_served": (
        "The server sent no applied identities document for this run, so nothing could be matched.",
        "The server sent no applied identities document for this run, so nothing could be matched.",
    ),
    "withheld_by_the_server": (
        "The server withheld which unit this belongs to.",
        "The server withheld which unit these belong to.",
    ),
    "read_before_the_binding_was_recorded": (
        "The scan is older than the document that ties this to a unit. Scan again.",
        "The scan is older than the document that ties these to a unit. Scan again.",
    ),
    "deleted_by_the_latest_tracked_apply": (
        "A deployment is recorded as having deleted this. The scan may be older than the deletion.",
        "A deployment is recorded as having deleted these. The scan may be older than the deletion.",
    ),
    "possibly_managed_identity_unknown": (
        "This may belong to a unit. A unit has a resource that could be of the same kind, but its cloud identifier "
        "is not known, so the CLI cannot tell.",
        "These may belong to a unit. A unit has a resource that could be of the same kind, but its cloud identifier "
        "is not known, so the CLI cannot tell.",
    ),
    "not_in_any_applied_identities_served": (
        "No unit's applied identities document lists this. It may be managed outside this stack.",
        "No unit's applied identities document lists these. They may be managed outside this stack.",
    ),
}


@dataclass(frozen=True)
class Fact:
    """A sentence, the units it is about, and a sentence that follows them."""

    sentence: str
    names: tuple[str, ...] = ()
    then: str = ""

    @property
    def lines(self) -> list[str]:
        """The fact as console lines: the list is on lines of its own."""
        return [self.sentence, *(f"  {line}" for line in listed_lines(self.names)), *([self.then] if self.then else [])]

    @property
    def whole(self) -> str:
        """The fact as one string."""
        listed = f"{', '.join(self.names)}." if self.names else ""
        return " ".join(part for part in (self.sentence, listed, self.then) if part)


@dataclass(frozen=True)
class LeftOut:
    """The units the run does not cover although the project or the server knows them."""

    declared_not_covered: tuple[str, ...]
    no_longer_current: tuple[str, ...]


def listed_lines(names: Sequence[str]) -> list[str]:
    """``names`` separated by commas, broken into lines that a console does not cut."""
    lines: list[str] = []
    for name in names:
        if lines and len(lines[-1]) + len(name) + 2 <= _LIST_LINE_CHARACTERS:
            lines[-1] = f"{lines[-1]}, {name}"
        else:
            if lines:
                lines[-1] = f"{lines[-1]},"
            lines.append(name)
    return lines


def unit_sentence(unit: UnitResult) -> str:
    """What the check of ``unit`` found. A failed check is always said to have failed."""
    if unit.check_failed:
        also = {ExitCode.COVERAGE_GAP: FAILED_AND_INCOMPLETE, ExitCode.INDETERMINATE: FAILED_AND_UNDECIDED}
        return " ".join(part for part in (FAILED, also.get(unit.exit_code, "")) if part)
    if not unit.has_applied_identities:
        return NO_DOCUMENT
    if unit.exit_code is ExitCode.OK:
        return NOTHING_WAS_CHECKED if unit.note is not None else PASSED
    return UNDECIDED if unit.exit_code is ExitCode.INDETERMINATE else INCOMPLETE


def unmatched_heading(count: int, failed: int) -> str:
    """How many resources of the scan results belong to no unit."""
    if count == 1:
        return (
            "1 resource in the scan results could not be matched to a unit. "
            f"It failed {'a' if failed else 'no'} scanner check. This resource is not part of any unit's result."
        )
    return (
        f"{count} resources in the scan results could not be matched to a unit. {failed} of them failed a scanner "
        "check. These resources are not part of any unit's result."
    )


def unmatched_sentence(reason: str, count: int) -> str:
    one, several = UNMATCHED_SENTENCES[reason]
    return one if count == 1 else several


def assertions_sentence(required: int, with_a_resource: int) -> str:
    if required == 0:
        return "The run requires no assertion, so nothing was checked."
    if required == 1:
        selected = "at least one" if with_a_resource else "no"
        return f"The run requires 1 assertion. It selected {selected} resource that was matched to a unit."
    assertions = plural(required, "assertion", "assertions")
    return (
        f"The run requires {assertions}. {with_a_resource} of them selected at least one resource that was matched "
        "to a unit."
    )


def closing_sentence(code: ExitCode, result: RunResult) -> str:
    """The line that says how the command ends."""
    if code is not ExitCode.OK and result.exit_code is ExitCode.OK:
        return "Every check that applies passed, but the command had another problem. What needs attention:"
    if code is not ExitCode.OK:
        return "The runtime check did not pass. What needs attention:"
    said = "The runtime check passed. Every check that applies passed, and the server accepted every record."
    idle = sum(1 for unit in result.units if not unit.had_something_to_check)
    if not idle:
        return said
    return f"{said} {plural(idle, 'unit had', 'units had')} nothing to check."


def attention(
    code: ExitCode,
    result: RunResult,
    *,
    upload_problems: Sequence[str],
    units_without_record: Sequence[str],
    output_failed: bool,
) -> list[Fact]:
    """Why the command does not exit 0, each with the units it is about."""
    if code is ExitCode.OK:
        return []
    found = []
    if upload_problems:
        found.append(
            Fact(
                "The record upload had a problem for these units:",
                tuple(upload_problems),
                "The Record line of each unit says what happened.",
            )
        )
    documented = [unit for unit in result.units if unit.has_applied_identities]
    decided = (ExitCode.OK, ExitCode.ASSERTION_FAILED, ExitCode.INDETERMINATE)
    for sentence, names in (
        ("At least one check failed in these units:", [unit.unit for unit in result.units if unit.check_failed]),
        (
            "At least one check could not be decided in these units:",
            [unit.unit for unit in result.units if unit.exit_code is ExitCode.INDETERMINATE],
        ),
        (
            "The check of these units is incomplete:",
            [unit.unit for unit in documented if unit.exit_code not in decided],
        ),
        (
            "The server sent this run no applied identities document for these units:",
            result.units_without_applied_identities,
        ),
    ):
        if names:
            found.append(Fact(sentence, tuple(names)))
    if result.unknown_opening_unit is not None:
        found.append(Fact(UNKNOWN_OPENING_UNIT_REASON.format(unit=result.unknown_opening_unit)))
    if result.reading_names_no_account:
        found.append(Fact(NO_ACCOUNT_REASON))
    if result.reading_is_empty:
        found.append(Fact(EMPTY_READING_REASON))
    if not any(unit.had_something_to_check for unit in result.units):
        found.append(Fact(NOTHING_TO_CHECK_REASON))
    if units_without_record:
        found.append(Fact(NO_RECORD, tuple(units_without_record)))
    if output_failed:
        found.append(Fact(OUTPUT_NOT_WRITTEN))
    return found


def next_steps(
    result: RunResult,
    records: dict[str, Path | None],
    *,
    advice: str | None,
    every_record_checked: bool,
    environment: str,
) -> list[str]:
    """What to do now. ``records`` is the record of each unit, or ``None`` when none was written. ``advice`` is what
    the upload says of records the server may still accept. ``every_record_checked`` is whether the server accepted
    or refused the record of every unit, and only then is closing the run advised."""
    lines = []
    for unit in result.units:
        record = records[unit.unit]
        if unit.unit == result.unknown_opening_unit:
            lines.append("Check again with --opening-unit and a unit that was deployed.")
        elif not unit.has_applied_identities:
            lines.append(f"Deploy unit {unit.unit} in a tracked run, then check again.")
        elif unit.exit_code is not ExitCode.OK and record is not None:
            lines.append(f"To see which checks and why, run: {RECORD_REPORT_COMMAND.format(record=typed(record))}")
    if advice is not None:
        return [*lines, *advice.split("\n")]
    if not every_record_checked:
        return [*lines, NOT_ALL_CHECKED]
    close = f"iltero run close --runtime-check --environment {environment}"
    return [*lines, f"Close the run from a later job: {close}"]
