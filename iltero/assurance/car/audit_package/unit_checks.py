"""Checking the record in one unit folder of an audit package against the files it cites and its run statement."""

from __future__ import annotations

import dataclasses
import os
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from iltero_schemas.admission import NO_KEPT_FILES
from iltero_schemas.audit_package import (
    RUN_STATEMENT_FILE_NAME,
    RUNS_FOLDER,
    UNITS_FOLDER,
    CitedFiles,
    RecordRead,
    RecordReading,
)
from iltero_schemas.models.common.report_trust import WITH_A_PROBLEM_REASONS
from iltero_schemas.models.common.verification_states import NOT_GIVEN_RESULTS

from iltero.assurance.bundle.served_keys import revoked_bundle_keys, unlisted_bundle_keys
from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.car.audit_package.other_records import OtherRecords
from iltero.assurance.car.audit_package.scratch_paths import hidden, hidden_in
from iltero.assurance.car.audit_package.unit_readings import UnitRead, differences_of
from iltero.assurance.car.audit_package.unit_result import (
    STOPS_THE_COMMAND,
    CitedFileProblem,
    RecordState,
    UnitResult,
)
from iltero.assurance.car.claims import Claim
from iltero.assurance.car.loaded_record import Problem, Record
from iltero.assurance.car.not_given import bundle_signature_not_checked
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE, RecordsToCompare
from iltero.assurance.car.report.display import (
    record_that_differs_without_its_cited_files,
    record_with_its_cited_files,
    record_without_its_cited_files,
)
from iltero.assurance.car.revoked_keys import revoked_keys_sentence
from iltero.assurance.car.verified import VerifyReport, verify_record, verify_unopened_record
from iltero.assurance.car.vulnerability_notes import NO_NOTES, VulnerabilityNotes, vulnerability_notes
from iltero.core.exceptions import IlteroError
from iltero.core.exit_codes import ExitCode

# What a unit's notes say when the notes of its scanners' findings could not be made. The reading is not changed by it.
NOTES_NOT_MADE: Final = "The notes on this record's vulnerability findings could not be made: {why}"
# The listings of a record in the run statement for which the contract's sentences, which say that the run statement
# names this record, are true.
_NAMED_BY_THE_STATEMENT: Final = frozenset({"subject", "counting_record"})
# What a record of a run that does not hold says when its own integrity check fails. The record is not verified there,
# so nothing else says it.
OWN_INTEGRITY_FAILS: Final = "The record fails its own integrity check."


@dataclass(frozen=True)
class UnitContext:
    """What checking one unit's record needs besides the record: where it is, what it cites and what it is checked
    against."""

    run_id: str
    folder: str
    # The digest the package lists for the record's file.
    listed: str
    record: Record
    # How the record compares with the run statement, or ``None`` when there is no statement to compare it with.
    read: RecordRead | None
    cited: CitedFiles
    # The bytes of the run statement that verified, or ``None`` when none did.
    statement: bytes | None
    # Whether the run holds: its run statement verified and the contract finds no problem in its folder. No
    # record of another run is verified.
    relied_on: bool
    # Whether the record holds its own integrity checks. When it does not, its cited files are never opened.
    integrity_holds: bool
    # Why the comparison with the run statement failed, when it did.
    compare_error: str | None
    signing_keys_source: SigningKeysSource
    scratch: Path
    # The other records of the record's unit and run it is compared with, or ``None`` when the comparison is not made.
    # It is made only when the run holds, the record agrees with its run statement and holds its own integrity, and its
    # cited files are all held.
    other_records: OtherRecords | None


# What the user does about a record that could not be decided for want of both a key and files.
GIVE_BOTH: Final = "Give the missing files and a signing keys file that lists the key."
# Stands in a command for the path of a signing keys file the user still has to get.
CURRENT_SIGNING_KEYS_FILE: Final = "CURRENT_SIGNING_KEYS_FILE"
THEN_RUN: Final = (
    "To check the record then, run this command with the path of that signing keys file in place of "
    f"{CURRENT_SIGNING_KEYS_FILE}: {{command}}"
)


def command_for(
    run_id: str, folder: str, signing_keys_source: SigningKeysSource, *, needs_another_keys_file: bool = False
) -> str:
    """The command that verifies the record in the unit folder ``folder`` with its run statement, from the folder the
    package was extracted to.

    With ``needs_another_keys_file``, the file given does not list a key of the record, so the command names a
    placeholder instead of that file."""
    run = f"{RUNS_FOLDER}/{run_id}"
    command = f"iltero record verify --statement {run}/{RUN_STATEMENT_FILE_NAME}"
    if needs_another_keys_file:
        command += f" --signing-keys-file {CURRENT_SIGNING_KEYS_FILE}"
    elif signing_keys_source.path is not None:
        # The command runs from the folder the package was extracted to, so a relative path would name another file.
        command += f" --signing-keys-file {shlex.quote(os.path.abspath(signing_keys_source.path))}"
    return f"{command} {run}/{UNITS_FOLDER}/{folder}"


def _hidden_problem(problem: Problem, folder: Path) -> Problem:
    """``problem`` with the scratch folder's path removed from its words."""
    words = None if problem.words is None else hidden(problem.words, folder)
    return Problem(hidden(problem.where, folder), hidden(problem.message, folder), words)


def _hidden_report(report: VerifyReport, folder: Path) -> VerifyReport:
    """``report`` with the scratch folder's path removed from what a reader sees of it."""
    return dataclasses.replace(
        report,
        claims=tuple(Claim(claim.key, claim.label, hidden(claim.value, folder)) for claim in report.claims),
        problems=tuple(_hidden_problem(p, folder) for p in report.problems),
        # What the contract could not decide stays in the report's own result. These are only the names shown.
        files_not_given=tuple(_hidden_problem(p, folder) for p in report.files_not_given),
        notes=tuple(hidden(note, folder) for note in report.notes),
        # Once the notes are made, nothing reads the files the report was made from.
        kept_files=NO_KEPT_FILES,
        resolutions=None,
    )


def _hidden_notes(notes: VulnerabilityNotes, folder: Path) -> VulnerabilityNotes:
    return VulnerabilityNotes(
        tuple(hidden(line, folder) for line in notes.scan_lines),
        tuple(hidden(line, folder) for line in notes.stage_notes),
        {code: hidden(line, folder) for code, line in notes.reason_notes.items()},
        notes.finding_lines,
    )


def _verified(context: UnitContext) -> tuple[VerifyReport | None, IlteroError | None]:
    """The verification of the record, or the error the CLI reports when it could not finish it.

    A record of a run that does not hold is not verified. Nor is a record of a run that does, whose cited files are
    neither all held nor in a problem. A record whose own integrity fails is verified without opening any file it
    cites, so that is never left unsaid.
    """
    cited = context.cited
    if not context.relied_on or (context.integrity_holds and cited.not_held and not cited.problems):
        return None, None
    try:
        if context.integrity_holds:
            report = verify_record(
                context.record,
                context.signing_keys_source,
                context.statement,
                cited_files_hold=cited.complete,
                compare_with=NO_RECORDS_TO_COMPARE
                if context.other_records is None
                else RecordsToCompare.found(context.other_records.found),
            )
        else:
            report = verify_unopened_record(context.record, context.signing_keys_source, context.statement)
    except STOPS_THE_COMMAND:
        raise
    except IlteroError as exc:
        return None, exc
    return report, None


def _reading(context: UnitContext, report: VerifyReport | None) -> RecordReading:
    """What the contract's reader finds in this record: a report, or the reason it has none.

    The reading fills the population table and the period report. A record of a run that does not hold has no report
    there. Nor has a record of a run that is, whose cited files are not held.
    """
    cited = context.cited
    held = len(cited.not_held)
    car = context.record.car
    if not context.relied_on:
        return RecordReading(context.folder, context.listed, car, None, "run_not_checked", held)
    if cited.not_held and not cited.problems:
        return RecordReading(context.folder, context.listed, car, None, "cited_files_not_held", held)
    # A record whose comparison with its run statement failed is not counted, as its exit code says.
    if report is None or context.compare_error is not None:
        return RecordReading(context.folder, context.listed, car, None, "check_did_not_finish", held)
    return RecordReading(context.folder, context.listed, car, report.verification, None, held)


def _problems_of(record: Record, cited: CitedFiles) -> tuple[CitedFileProblem, ...]:
    """The cited files that are not the files the record names, with the digest and size the record names for each."""
    named = {ref.path: ref for ref in record.car.evidence_refs}
    return tuple(
        CitedFileProblem(p.reason, p.path, named[p.path].digest, named[p.path].size_bytes) for p in cited.problems
    )


def unit_not_checked(unit: UnitRead, record: Record, message: str) -> UnitResult:
    """A record whose cited files could not be put in place, so the check of it did not finish. ``message`` says why."""
    reading = RecordReading(unit.folder, unit.listed, record.car, None, "check_did_not_finish", unit.not_held)
    differences = differences_of(unit.read)
    problems = (message, *(() if unit.compare_error is None else (unit.compare_error,)))
    return UnitResult(unit.folder, "check_did_not_finish", reading, problems=problems, differences=differences)


def _own_problems(context: UnitContext) -> tuple[str, ...]:
    """What is wrong with the record itself, apart from its cited files and its run statement. That is the comparison
    that failed and, in a run that does not hold, where the record is not verified, that its integrity check fails."""
    found = () if context.compare_error is None else (context.compare_error,)
    if not context.relied_on and not context.integrity_holds:
        return (*found, OWN_INTEGRITY_FAILS)
    return found


def _listing_names_the_record(context: UnitContext) -> bool:
    """Whether the run statement names this record: the contract's sentences for a record without its cited files say
    so, and are true only then."""
    return context.read is not None and context.read.comparison.listed_as in _NAMED_BY_THE_STATEMENT


def _key_lines(context: UnitContext) -> tuple[str, ...]:
    """What the signing keys file says of the keys the record's served bundles name: a revoked key, and a key it does
    not list. For a record that is not verified, so no verification report says either."""
    car, keys = context.record.car, context.signing_keys_source.keys()
    revoked = revoked_keys_sentence(car, keys, None)
    unlisted = unlisted_bundle_keys(car, keys)
    return (
        *(() if revoked is None else (revoked,)),
        *((bundle_signature_not_checked(unlisted, context.signing_keys_source),) if unlisted else ()),
    )


def _not_held_with_a_key_problem(
    context: UnitContext, reading: RecordReading, not_held: tuple[str, ...], command: str | None
) -> UnitResult | None:
    """A record with files not held whose bundle's key is revoked or not listed, or ``None`` when neither is so. The
    contract's sentence for files not held says that nothing differs, which such a key cannot support.

    A revoked key fails the record. A key that is not listed leaves it undecided."""
    lines = _key_lines(context)
    if not lines:
        return None
    revoked = revoked_bundle_keys(context.record.car, context.signing_keys_source.keys())
    then = () if revoked or command is None else (THEN_RUN.format(command=command),)
    next_step = () if revoked else (GIVE_BOTH, *then)
    return UnitResult(
        context.folder,
        "does_not_verify" if revoked else "could_not_decide",
        reading,
        problems=(*lines, *next_step, *_own_problems(context)),
        not_held=not_held,
        sources=dict(context.cited.sources),
        command=command if then else None,
    )


def unit_result(context: UnitContext) -> UnitResult:
    """One unit's result, in this order: a cited file that differs; a difference from the run statement; cited files
    that are neither in the package nor given; then verification with the run statement, when there is one.

    A record with files not held, whose served bundle names a revoked key, does not verify. One whose key the signing
    keys file does not list could not be decided. Either way the key is named beside the files.

    In a run that holds, the record is verified whatever the state, so the contract's reader has a report for each
    record it can give one. A record of a run that does not hold is not verified. An error that stopped the verification
    is among the unit's problems whatever the state.
    """
    record, cited, read = context.record, context.cited, context.read
    command = None
    if context.statement is not None:
        command = command_for(
            context.run_id,
            context.folder,
            context.signing_keys_source,
            needs_another_keys_file=bool(unlisted_bundle_keys(record.car, context.signing_keys_source.keys())),
        )
    sources = dict(cited.sources)
    not_held = tuple(f"{file.path} {file.digest} {file.size}" for file in cited.not_held)
    differences = differences_of(read)
    report, error = _verified(context)
    reading = _reading(context, report)
    kept = None if report is None else _hidden_report(report, context.scratch)
    stopped = () if error is None else (hidden(error.message, context.scratch),)
    own = _own_problems(context)
    keys_said = _key_lines(context) if context.relied_on and report is None else ()
    shown = (
        None
        if report is None
        else hidden_in(report.verification.model_dump(mode="json", by_alias=True), context.scratch)
    )
    if cited.problems:
        problems = tuple(p.problem for p in cited.problems)
        return UnitResult(
            context.folder,
            "cited_files_differ",
            reading,
            problems=(*problems, *keys_said, *own, *stopped),
            differences=differences,
            cited_file_problems=_problems_of(record, cited),
            not_held=not_held,
            sources=sources,
            verification=shown,
            report=kept,
        )
    if differences:
        sentence = None
        # The contract's sentence says the record was given no trust level, which is true only with no report, and
        # suggests a check that is made only of a run that holds.
        if (
            context.relied_on
            and not_held
            and report is None
            and command is not None
            and _listing_names_the_record(context)
        ):
            sentence = record_that_differs_without_its_cited_files(
                unit=record.car.unit, files=cited.listing, record_verify_command=command
            )
        return UnitResult(
            context.folder,
            "differs_from_statement",
            reading,
            problems=(*differences, *keys_said, *own, *stopped),
            differences=differences,
            sentence=sentence,
            not_held=not_held,
            command=command if sentence is not None else None,
            sources=sources,
            verification=shown,
            report=kept,
        )
    if context.relied_on and cited.not_held and report is None and error is None:
        found = _not_held_with_a_key_problem(context, reading, not_held, command)
        if found is not None:
            return found
        sentence = None
        if command is not None and _listing_names_the_record(context):
            sentence = record_without_its_cited_files(
                unit=record.car.unit, files=cited.listing, record_verify_command=command
            )
        return UnitResult(
            context.folder,
            "cited_files_not_held",
            reading,
            problems=own,
            sentence=sentence,
            not_held=not_held,
            command=command if sentence is not None else None,
            sources=sources,
        )
    return _verified_unit(context, report, error, command, not_held, keys_said)


def _notes_of(context: UnitContext, report: VerifyReport) -> VulnerabilityNotes:
    """The notes on the record's vulnerability findings. Failing to make them changes nothing else, and says so."""
    try:
        return _hidden_notes(vulnerability_notes(context.record, report), context.scratch)
    except STOPS_THE_COMMAND:
        raise
    except IlteroError as exc:
        why = hidden(exc.message, context.scratch)
        return dataclasses.replace(NO_NOTES, stage_notes=(NOTES_NOT_MADE.format(why=why),))


def _not_given(report: VerifyReport) -> bool:
    """Whether the record could not be decided only because something was not given. The contract's answer decides. A
    record that also fails for another reason is not one of these."""
    integrity = report.verification.properties.integrity
    return (integrity.state, integrity.reason) in NOT_GIVEN_RESULTS.values() and (
        report.verification.trust_level.reason not in WITH_A_PROBLEM_REASONS
    )


def _verified_unit(
    context: UnitContext,
    report: VerifyReport | None,
    error: IlteroError | None,
    command: str | None,
    not_held: tuple[str, ...],
    keys_said: tuple[str, ...],
) -> UnitResult:
    """The result of a record that agrees with its run statement and has no cited file that differs: one of a run that
    does not hold, which is not checked, or one whose cited files are held or whose own integrity fails.

    ``keys_said`` names the revoked and unlisted keys of a record whose check did not finish."""
    sources = dict(context.cited.sources)
    own = _own_problems(context)
    if not context.relied_on:
        return UnitResult(
            context.folder,
            "run_does_not_hold",
            _reading(context, None),
            problems=own,
            not_held=not_held,
            sources=sources,
        )
    if report is None:
        message = "The check of the record did not finish." if error is None else hidden(error.message, context.scratch)
        return UnitResult(
            context.folder,
            "check_did_not_finish",
            _reading(context, None),
            problems=(message, *keys_said, *own),
            not_held=not_held,
            command=command,
            sources=sources,
        )
    notes = _notes_of(context, report)
    # A record whose comparison with its run statement failed is never shown as verified, whatever the report says.
    holds = report.exit_code is ExitCode.OK and context.compare_error is None
    state: RecordState = "verified" if holds else "does_not_verify"
    if not holds and context.compare_error is None and _not_given(report):
        state = "could_not_decide"
    return UnitResult(
        context.folder,
        state,
        _reading(context, report),
        problems=own,
        sentence=record_with_its_cited_files() if context.integrity_holds and not not_held else None,
        not_held=not_held,
        command=command,
        report=_hidden_report(report, context.scratch),
        verification=hidden_in(report.verification.model_dump(mode="json", by_alias=True), context.scratch),
        notes=notes,
        sources=sources,
        other_records=context.other_records,
    )
