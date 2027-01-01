"""What a runtime check of a whole run ends with: one result for each unit, folded into one exit code.

A unit's own exit code comes from its record. Some things only all the units together show, and each of them makes the
run incomplete, with exit code 6 (a gap in coverage): the pipeline gave an empty reading, the report names no cloud
account, a unit was served no applied identities document, or no unit had anything to check. A check that failed is
still reported as failed, even when exit code 6 ranks above the code of a failed check. Resources of the reading that
belong to no unit are counted, and change no exit code.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from iltero.assurance.run.explain import plural
from iltero.assurance.run.result import CHECKS_MET, CHECKS_NOT_MET, INCOMPLETE, NOTHING_TO_CHECK, UNDECIDED
from iltero.core.exit_codes import ExitCode, highest

# What a unit that ran no check says, when nothing else is wrong with it.
NOTHING_WAS_CHECKED: Final = "Nothing was checked, because the unit has no resource that a check selects."
# Why a run is incomplete, each as a sentence about the whole run.
EMPTY_READING_REASON: Final = "The pipeline said the scanner wrote no report, so nothing shows that the scanner ran."
NO_ACCOUNT_REASON: Final = (
    "No result of the checks this run uses shows a cloud account. The CLI could not tell whether the scanner read "
    "the right account."
)
UNKNOWN_OPENING_UNIT_REASON: Final = (
    "The run covers no deployment of unit {unit}, which opened it. Pass --opening-unit with a unit that was deployed."
)
NOTHING_TO_CHECK_REASON: Final = "No unit had anything to check."
# Said of a unit when the run's exit code comes from another unit's own result.
ANOTHER_UNIT_REASON: Final = "Another unit of the run did not pass."


@dataclass(frozen=True)
class UnitResult:
    """What the check of one unit ends with."""

    unit: str
    exit_code: ExitCode
    # Whether any check was about something: false when every check found nothing of its type in the unit.
    had_something_to_check: bool
    check_failed: bool
    has_applied_identities: bool

    @property
    def note(self) -> str | None:
        """The sentence to say about a unit that passed without running a check, or ``None``."""
        if self.had_something_to_check or self.exit_code is not ExitCode.OK:
            return None
        return NOTHING_WAS_CHECKED

    @property
    def outcome(self) -> str:
        """What the check of the unit found, as one of the outcome words of a summary. It may differ from the word the
        unit's own summary holds, which also tells apart a met stage with gaps and one that required no assertion. A
        failed check is always said to have failed, even when a code that ranks above it decides the unit's exit
        code."""
        if self.check_failed:
            return CHECKS_NOT_MET
        if not self.has_applied_identities:
            return INCOMPLETE
        if self.exit_code is ExitCode.OK:
            return NOTHING_TO_CHECK if self.note is not None else CHECKS_MET
        return UNDECIDED if self.exit_code is ExitCode.INDETERMINATE else INCOMPLETE


@dataclass(frozen=True)
class RunResult:
    """What the runtime check of a run ends with."""

    units: tuple[UnitResult, ...]
    exit_code: ExitCode
    check_failed: bool
    reading_is_empty: bool
    reading_names_no_account: bool
    units_without_applied_identities: tuple[str, ...]
    # Whether the server knows the current units from the applied identities documents it holds and nothing else.
    applied_documents_only: bool
    # How many resources of the reading belong to no unit, by the contract's reason.
    unresolved_by_reason: Mapping[str, int]
    # How many of those resources failed a check.
    unresolved_failed: int
    # Why the run as a whole is incomplete, as sentences. Empty when only the units' own results decide the exit code.
    reasons: tuple[str, ...]
    # The unit that opened the run, when the server knows no deployment of it.
    unknown_opening_unit: str | None = None


def fold_unit_results(
    units: Sequence[UnitResult],
    *,
    reading_is_empty: bool,
    reading_names_no_account: bool,
    applied_documents_only: bool,
    unresolved_by_reason: Mapping[str, int],
    unresolved_failed: int,
    unknown_opening_unit: str | None = None,
) -> RunResult:
    """The result of the run. ``units`` holds one result for each unit the run covers."""
    if not units:
        raise ValueError("a run covers at least one unit")
    without = tuple(sorted(unit.unit for unit in units if not unit.has_applied_identities))
    reasons = []
    if reading_is_empty:
        reasons.append(EMPTY_READING_REASON)
    if reading_names_no_account:
        reasons.append(NO_ACCOUNT_REASON)
    if without:
        served = plural(len(without), "unit was", "units were")
        reasons.append(f"{served} served no applied identities document.")
    if unknown_opening_unit is not None:
        reasons.append(UNKNOWN_OPENING_UNIT_REASON.format(unit=unknown_opening_unit))
    if not any(unit.had_something_to_check for unit in units):
        reasons.append(NOTHING_TO_CHECK_REASON)
    codes = [unit.exit_code for unit in units]
    if reasons:
        codes.append(ExitCode.COVERAGE_GAP)
    return RunResult(
        units=tuple(units),
        exit_code=highest(codes),
        check_failed=any(unit.check_failed for unit in units),
        reading_is_empty=reading_is_empty,
        reading_names_no_account=reading_names_no_account,
        units_without_applied_identities=without,
        applied_documents_only=applied_documents_only,
        unresolved_by_reason=dict(sorted(unresolved_by_reason.items())),
        unresolved_failed=unresolved_failed,
        reasons=tuple(reasons),
        unknown_opening_unit=unknown_opening_unit,
    )


def reasons_of(unit: UnitResult, run: RunResult) -> tuple[str, ...]:
    """Why the run fails, as said in ``unit``'s summary. Empty when the run exits 0, and when the unit's own result
    gives the run's exit code."""
    if run.reasons:
        return run.reasons
    if unit.exit_code is not run.exit_code:
        return (ANOTHER_UNIT_REASON,)
    return ()
