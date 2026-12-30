"""Checking each run an audit package holds.

The package's statement says which files each run folder holds. For each folder this module verifies the run
statement the server signed, reads each unit's record, compares it with the run statement and has the contract list
what does not hold together. Only then is a record checked against the files it cites, which the package holds or the
reader gave beside it, and verified with its run statement. That is done only in a run that holds: one whose
run statement verified and whose folder has no problem. No record of any other run is checked or counted. A run whose
statement is refused is read no further.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from iltero_schemas.audit_package import (
    RUN_CHECK_DID_NOT_FINISH_PROBLEM,
    CitedFiles,
    PackagedRun,
    RecordNotRead,
    RecordRead,
    RecordReading,
    RunProblem,
    RunReading,
    packaged_runs,
    run_problems,
    run_store_files,
)
from iltero_schemas.models.common.car import CAR
from iltero_schemas.statement import RunStatementError, VerifiedRunStatement, verify_run_statement
from iltero_schemas.statement.envelope import read_envelope
from iltero_schemas.statement.reasons import KEY_NOT_TRUSTED

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.bundle.trust import es256_signature_verifies
from iltero.assurance.car.audit_package.given_folder import GivenFolder
from iltero.assurance.car.audit_package.other_records import OtherRecords, other_records_of
from iltero.assurance.car.audit_package.read import UnpackedPackage
from iltero.assurance.car.audit_package.scratch_paths import hidden
from iltero.assurance.car.audit_package.signing_keys_report import signature_not_checked
from iltero.assurance.car.audit_package.unit_checks import UnitContext, unit_not_checked, unit_result
from iltero.assurance.car.audit_package.unit_readings import (
    Checking,
    UnitRead,
    differences_of,
    not_checked_reading,
    read_record,
    read_units,
)
from iltero.assurance.car.audit_package.unit_result import STOPS_THE_COMMAND, UnitResult
from iltero.assurance.car.run_statement_file import statement_bytes
from iltero.assurance.car.signer import Signer, signer_of
from iltero.core.exceptions import IlteroError, InvalidInputError
from iltero.core.exit_codes import ExitCode, highest

# The reason shown when a run statement could not be read at all.
RUN_STATEMENT_NOT_READ: Final = "run_statement_not_read"
# The reason shown when the CLI reports an error while it checks a run.
RUN_NOT_CHECKED: Final = "run_not_checked"
# What a record says when the check of another record of its run did not finish, so no record of the run is counted.
NOT_COUNTED_AFTER_UNFINISHED: Final = (
    "The check of another record of this run did not finish, so this record is not counted."
)


@dataclass(frozen=True)
class RunResult:
    """What was found in one run folder."""

    folder: str
    # The refusal of the run statement, as its reason and its sentence, and nothing else is known of the run.
    refusal: tuple[str, str] | None
    signer: Signer | None
    statement_digest: str | None
    problems: tuple[RunProblem, ...]
    # The unit folders, named even when no record of the run is checked.
    unit_folders: tuple[str, ...]
    # The result for each record that was read, also in a run whose folder has a problem. A record of a run that does
    # not hold is not checked, and neither is one whose cited files cannot be put in place.
    units: tuple[UnitResult, ...]
    # What the contract's reader finds in the run folder, which the population table and the period report are made of.
    reading: RunReading
    # The run statement that verified, which the run lists of the package's months are compared with.
    statement: VerifiedRunStatement | None = None
    # The digest and path of each file the run's store is expected to hold, which the files given beside the package
    # are compared with.
    store_files: frozenset[tuple[str, str]] = frozenset()

    @property
    def exit_code(self) -> ExitCode:
        failed = self.refusal is not None or bool(self.problems)
        return highest([ExitCode.INTEGRITY_FAILED if failed else ExitCode.OK, *(unit.exit_code for unit in self.units)])


def _store_files(cars: list[CAR], statement: VerifiedRunStatement | None) -> frozenset[tuple[str, str]]:
    """The digest and path of each file the run's store is expected to hold. Without a verified run statement, only the
    files the records cite are known."""
    if statement is None:
        return frozenset((ref.digest, ref.path) for car in cars for ref in car.evidence_refs)
    return run_store_files(cars, statement)


def _run_problems(
    checking: Checking,
    packaged: PackagedRun,
    statement: VerifiedRunStatement | None,
    reads: Mapping[str, RecordRead | RecordNotRead],
) -> list[RunProblem]:
    """The problems the contract finds in the run folder, which it reads the package's other-record files for."""
    predicate = checking.unpacked.package.statement.predicate
    return run_problems(packaged, statement, predicate, reads, files=checking.other_record_files)


def _other_records(
    checking: Checking,
    packaged: PackagedRun,
    unit: UnitRead,
    statement: VerifiedRunStatement | None,
    relied_on: bool,
) -> OtherRecords | None:
    """The other records of the unit the record is compared with, or ``None`` when the comparison is not made. It is
    made only when the run holds, the record agrees with its run statement and holds its own integrity, and every file
    it cites is held."""
    record, cited = unit.record, unit.cited
    if (
        not relied_on
        or statement is None
        or record is None
        or not isinstance(cited, CitedFiles)
        or not (unit.integrity_holds and cited.complete)
        or unit.compare_error is not None
        or differences_of(unit.read)
    ):
        return None
    return other_records_of(record.car, packaged, statement, checking.other_record_files, checking.given)


def _check_unit(
    checking: Checking,
    packaged: PackagedRun,
    unit: UnitRead,
    data: bytes | None,
    statement: VerifiedRunStatement | None,
    relied_on: bool,
) -> UnitResult:
    """One unit's result. An error the CLI reports while checking it fails that unit and no other, unless it stops the
    whole command."""
    scratch = checking.unpacked.folder
    record, cited = unit.record, unit.cited
    if record is None or cited is None:
        raise ValueError("only a record that was read is checked")
    if isinstance(cited, str):
        return unit_not_checked(unit, record, cited)
    try:
        context = UnitContext(
            packaged.run_id,
            unit.folder,
            unit.listed,
            record,
            unit.read,
            cited,
            data,
            relied_on,
            unit.integrity_holds,
            unit.compare_error,
            checking.signing_keys_source,
            scratch,
            _other_records(checking, packaged, unit, statement, relied_on),
        )
        return unit_result(context)
    except STOPS_THE_COMMAND:
        raise
    except IlteroError as exc:
        reading = RecordReading(unit.folder, unit.listed, record.car, None, "check_did_not_finish", unit.not_held)
        return UnitResult(unit.folder, "check_did_not_finish", reading, problems=(hidden(exc.message, scratch),))


def _not_checked(
    checking: Checking, packaged: PackagedRun, shown: tuple[str, str], statement_refusal: str | None
) -> RunResult:
    """A run none of whose records is checked, because its statement was refused (``statement_refusal`` is the reason)
    or could not be read. The records are read, so what the table says of them is true.

    A statement that could not be read is as good as none for the contract's reader, so the run's folder has the
    problem of holding none.
    """
    units = read_units(checking, packaged, None, checking.signing_keys_source.required_file().keys)
    problems: tuple[RunProblem, ...] = ()
    if statement_refusal is None:
        reads = {unit.folder: unit.for_problems() for unit in units}
        problems = tuple(_run_problems(checking, packaged, None, reads))
    readings = tuple(not_checked_reading(unit, "run_not_checked") for unit in units)
    reading = RunReading(packaged, None, statement_refusal, problems, readings)
    cars = [unit.record.car for unit in units if unit.record is not None]
    folders = tuple(unit.folder for unit in units)
    return RunResult(packaged.run_id, shown, None, None, (), folders, (), reading, None, _store_files(cars, None))


def _failed(
    checking: Checking,
    packaged: PackagedRun,
    message: str,
    statement: VerifiedRunStatement | None,
    problems: tuple[RunProblem, ...],
) -> RunResult:
    """A run the CLI reported an error while it checked. The statement that verified and the problems found so far are
    kept, and the run has the problem that its check did not finish. With no statement the run's folder has the problem
    of holding none. Each record is read again and none is counted, so the run's reading says the check of each did
    not finish."""
    records = {unit: read_record(checking.unpacked, packaged, unit) for unit in sorted(packaged.record_files)}
    if statement is None and not problems:
        reads: dict[str, RecordRead | RecordNotRead] = {unit: RecordNotRead() for unit in records}
        problems = tuple(_run_problems(checking, packaged, None, reads))
    if RUN_CHECK_DID_NOT_FINISH_PROBLEM not in problems:
        problems = (*problems, RUN_CHECK_DID_NOT_FINISH_PROBLEM)
    readings = tuple(
        RecordReading(unit, packaged.record_files[unit].prefixed_digest, None, None, "record_not_read", 0)
        if record is None
        else RecordReading(
            unit, packaged.record_files[unit].prefixed_digest, record.car, None, "check_did_not_finish", 0
        )
        for unit, record in records.items()
    )
    cars = [record.car for record in records.values() if record is not None]
    reading = RunReading(packaged, statement, None, problems, readings)
    digest = None if statement is None else statement.digest
    signer = None if statement is None else signer_of(statement.key, checking.signing_keys_source)
    return RunResult(
        packaged.run_id,
        (RUN_NOT_CHECKED, message),
        signer,
        digest,
        problems,
        tuple(records),
        (),
        reading,
        statement,
        _store_files(cars, statement),
    )


def _did_not_finish(result: UnitResult) -> bool:
    """Whether the check of this record did not finish, whatever else was found of it."""
    return result.reading.not_checked_because == "check_did_not_finish"


def _unfinished(units: list[UnitRead], results: dict[str, UnitResult]) -> dict[str, UnitResult]:
    """The results of a run whose check did not finish. No record of the run is counted, so the contract is given the
    reading that the check of each did not finish, with no report.

    What was found of each record is kept, with the problem that the record is not counted, unless the record verified.
    A record that verified is shown as one that is not counted, and says nothing else.
    """
    found: dict[str, UnitResult] = {}
    for unit in units:
        record = unit.record
        if record is None:
            continue
        result = results[unit.folder]
        reading = not_checked_reading(unit, "check_did_not_finish")
        if _did_not_finish(result):
            found[unit.folder] = dataclasses.replace(result, reading=reading)
        elif result.state == "verified":
            found[unit.folder] = UnitResult(
                unit.folder, "not_counted", reading, not_held=result.not_held, sources=result.sources
            )
        else:
            found[unit.folder] = dataclasses.replace(
                result, reading=reading, problems=(*result.problems, NOT_COUNTED_AFTER_UNFINISHED)
            )
    return found


def _checked(
    checking: Checking, packaged: PackagedRun, statement: VerifiedRunStatement | None, data: bytes | None
) -> RunResult:
    """One run folder whose statement verified, or that holds none: its records, and the problems the contract finds
    in the folder. A record is checked only when the run holds. An error the CLI reports on the way fails the run
    and keeps what was found before it."""
    unpacked = checking.unpacked
    problems: tuple[RunProblem, ...] = ()
    try:
        keys = checking.signing_keys_source.required_file().keys
        units = read_units(checking, packaged, statement, keys)
        reads = {unit.folder: unit.for_problems() for unit in units}
        problems = tuple(_run_problems(checking, packaged, statement, reads))
        relied_on = statement is not None and not problems
        results = {
            unit.folder: _check_unit(checking, packaged, unit, data, statement, relied_on)
            for unit in units
            if unit.record is not None
        }
        unfinished = any(_did_not_finish(result) for result in results.values())
        if unfinished:
            problems = (*problems, RUN_CHECK_DID_NOT_FINISH_PROBLEM)
            results = _unfinished(units, results)
        readings = tuple(
            results[unit.folder].reading
            if unit.folder in results
            else not_checked_reading(unit, "run_not_checked" if not unfinished else "check_did_not_finish")
            for unit in units
        )
        reading = RunReading(packaged, statement, None, problems, readings)
        cars = [unit.record.car for unit in units if unit.record is not None]
        signer = None if statement is None else signer_of(statement.key, checking.signing_keys_source)
    except STOPS_THE_COMMAND:
        raise
    except IlteroError as exc:
        return _failed(checking, packaged, hidden(exc.message, unpacked.folder), statement, problems)
    digest = None if statement is None else statement.digest
    folders = tuple(unit.folder for unit in units)
    digests = _store_files(cars, statement)
    return RunResult(
        packaged.run_id, None, signer, digest, problems, folders, tuple(results.values()), reading, statement, digests
    )


def _check_run(checking: Checking, packaged: PackagedRun) -> RunResult:
    """One run folder: its statement, then its records."""
    unpacked = checking.unpacked
    keys = checking.signing_keys_source.required_file().keys
    statement: VerifiedRunStatement | None = None
    data: bytes | None = None
    if packaged.statement_path is not None:
        try:
            data = statement_bytes(unpacked.folder / packaged.statement_path)
            statement = verify_run_statement(data, keys, es256_signature_verifies)
        except RunStatementError as exc:
            message = str(exc)
            if exc.reason == KEY_NOT_TRUSTED:
                file = checking.signing_keys_source.required_file()
                message = signature_not_checked("run statement", file, read_envelope, data)
            return _not_checked(checking, packaged, (exc.reason, message), exc.reason)
        except InvalidInputError as exc:
            shown = (RUN_STATEMENT_NOT_READ, hidden(exc.message, unpacked.folder))
            return _not_checked(checking, packaged, shown, None)
    return _checked(checking, packaged, statement, data)


def check_runs(
    unpacked: UnpackedPackage, signing_keys_source: SigningKeysSource, given: GivenFolder | None
) -> tuple[RunResult, ...]:
    """The result of each run folder the package holds, in the order of the folders' names. An error the CLI reports
    while checking a run fails that run and no other, unless it stops the whole command: a refused folder of given
    files, or a disk that could not be written to.

    ``given`` is the folder of cited files given beside the package, or ``None`` when none was given.
    """
    listed = frozenset(file.name for file in unpacked.package.statement.subject)
    checking = Checking(unpacked, signing_keys_source, given, listed)
    results = []
    for packaged in packaged_runs(unpacked.package):
        try:
            results.append(_check_run(checking, packaged))
        except STOPS_THE_COMMAND:
            raise
        except IlteroError as exc:
            results.append(_failed(checking, packaged, hidden(exc.message, unpacked.folder), None, ()))
    return tuple(results)
