"""What was found of the record in one unit folder of an audit package, and what the contract's reader makes of it."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Final, Literal

from iltero_schemas.audit_package import RecordReading

from iltero.assurance.car.audit_package.given_folder import GivenFilesRefusedError
from iltero.assurance.car.audit_package.other_records import OtherRecords, exit_code_of
from iltero.assurance.car.verified import VerifyReport
from iltero.assurance.car.vulnerability_notes import NO_NOTES, VulnerabilityNotes
from iltero.core.exceptions import RecordNotSavedError
from iltero.core.exit_codes import ExitCode, highest

# What a unit's record is shown to be: the record verified; it was verified and does not hold; it cites files that are
# neither in the package nor given beside it; it could not be decided, because a signing key or a file of a runtime
# check was not given; it cites files the package or the given folder holds in other bytes; it
# differs from the run statement; the check of it did not finish; its run does not hold, so the record was not
# checked and is not counted; or the check of another record of its run did not finish, so this one is not counted.
# A record that cannot be read is a problem of its run. It has no state of its own.
RecordState = Literal[
    "verified",
    "does_not_verify",
    "could_not_decide",
    "cited_files_not_held",
    "cited_files_differ",
    "differs_from_statement",
    "check_did_not_finish",
    "run_does_not_hold",
    "not_counted",
]
# The states of a record that fails.
FAILED_STATES: Final = frozenset(
    {"does_not_verify", "cited_files_differ", "differs_from_statement", "check_did_not_finish"}
)

# The errors that stop the whole command, not only the record or run being checked: a refused folder of given files,
# and a disk that could not be written to.
STOPS_THE_COMMAND: Final = (GivenFilesRefusedError, RecordNotSavedError)


@dataclass(frozen=True)
class CitedFileProblem:
    """A cited file that is not the file the record names: the contract's code for it, the path the record cites it
    by, and the digest and size the record names."""

    reason: str
    path: str
    digest: str
    size: int


@dataclass(frozen=True)
class UnitResult:
    """What was found of the record in one unit folder, and the sentences that say so."""

    folder: str
    state: RecordState
    # What the contract's reader found in the record. The population table and the period report are made from it.
    reading: RecordReading
    # The differences from the run statement, the cited files that differ, or why verification failed or did not finish.
    problems: tuple[str, ...] = ()
    # The sentence the contract words for a record whose cited files are all held, in the package or given, or are not.
    # For a record that differs from its run statement, it follows the differences.
    sentence: str | None = None
    # The differences of the record from its run statement, whatever else was found of the record.
    differences: tuple[str, ...] = ()
    # The cited files that are not the files the record names.
    cited_file_problems: tuple[CitedFileProblem, ...] = ()
    # The files the record cites that are neither in the package nor given, as ``<path> <digest> <size>``.
    not_held: tuple[str, ...] = ()
    # Where each cited file that is the file the record names came from, by the path the record cites it by.
    sources: Mapping[str, str] = field(default_factory=dict)
    command: str | None = None
    report: VerifyReport | None = None
    # The contract's verification report, as a JSON document.
    verification: dict[str, Any] | None = None
    notes: VulnerabilityNotes = NO_NOTES
    # The other records of the unit the record was compared with, and why any other record the run statement lists was
    # left out, or ``None`` when the comparison was not made.
    other_records: OtherRecords | None = None

    @property
    def exit_code(self) -> ExitCode:
        if self.state in FAILED_STATES or self.state == "could_not_decide":
            return ExitCode.INTEGRITY_FAILED
        own = ExitCode.COVERAGE_GAP if self.state == "cited_files_not_held" else ExitCode.OK
        if self.other_records is None or self.report is None:
            return own
        return highest([own, exit_code_of(self.report.verification.unit_records)])
