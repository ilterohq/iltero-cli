"""What ``record verify`` says of a record: the CLI's own checks, the contract's verification report, and the lines a
reader is told.

The CLI checks what only a reader holding the files can check (``verify.own_checks``). The contract's verifier then
checks the files its stages kept and decides how far the record is trusted: it reads the record with those files and,
when given, the run statement the server signed when the run ended. A record whose own checks fail is never trusted,
whatever a statement says of it. A statement can only raise the trust level when its signature covers the record's
digest and was made with a key the signing keys file lists. A statement that does not hold, or that lists the record
as refused, fails verification.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import PurePath
from typing import Final, Literal

from iltero_schemas.canonical import now_rfc3339_milliseconds
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.numbered_files import FileNotGiven
from iltero_schemas.models.common.report_trust import (
    RUN_STATEMENT_KEY_NOT_HELD,
    WITH_A_PROBLEM_REASONS,
)
from iltero_schemas.models.common.verification import VerificationReport
from iltero_schemas.models.common.verification_states import NOT_GIVEN_RESULTS
from iltero_schemas.statement import RUN_STATEMENT_DOES_NOT_HOLD, PackagedRecordError, RunStatementError
from iltero_schemas.trust import KeyNotHeldError
from iltero_schemas.verifier import verification_report

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.bundle.trust import es256_signature_verifies
from iltero.assurance.car.claims import Claim, claims_of
from iltero.assurance.car.evaluator_note import other_evaluator_named
from iltero.assurance.car.kept_files import as_problems
from iltero.assurance.car.loaded_record import Problem, Record
from iltero.assurance.car.not_given import (
    NOT_GIVEN_WORDS,
    NotGivenWords,
    with_key_words,
)
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE, UNIT_RECORDS_FAILURES, RecordsToCompare
from iltero.assurance.car.report.display import (
    trust_reason,
)
from iltero.assurance.car.resolutions import Resolutions, resolutions_of
from iltero.assurance.car.revoked_keys import revoked_keys_sentence
from iltero.assurance.car.run_statement_line import (
    kept_file_storage_note,
    statement_signature_not_checked,
)
from iltero.assurance.car.signer import verification_file_notes
from iltero.assurance.car.verify import RecordChecks, own_checks, unopened_checks
from iltero.core.exceptions import EvaluatorError, IntegrityError, InvalidInputError
from iltero.core.exit_codes import ExitCode
from iltero.version import __version__

Outcome = Literal["ok", "failed"]
STATEMENT_FAILED = (
    "The run statement given does not verify, or does not match this record, so this record failed verification."
)
# What ``record verify`` says when the record says the server opened the run and no statement was found.
NO_STATEMENT_FOUND = "No run statement was given for this record of a tracked run. Give it with --statement <file>."
# The reasons a run statement gives for a record it does not accept, and so does not vouch for.
_STATEMENT_REFUSALS: Final = frozenset(
    {"refused_by_server", "run_statement_does_not_hold", "not_checked_by_the_server", RUN_STATEMENT_KEY_NOT_HELD}
)


def could_not_decide(report: VerificationReport) -> bool:
    """Whether the contract could not decide the record because something was not given: a signing key, or files of a
    runtime check that the record lists. This is the contract's own answer, so a text, a JSON report and an exit code
    never disagree about it."""
    found = (report.properties.integrity.state, report.properties.integrity.reason)
    return found in NOT_GIVEN_RESULTS.values()


@dataclass(frozen=True)
class VerifyReport:
    """What verification found: what can be claimed, everything that does not hold, and the contract's report."""

    source: PurePath
    claims: tuple[Claim, ...]
    problems: tuple[Problem, ...]
    # The files of a runtime check that the record lists and that are not given: the only kind of problem a record can
    # have and still be undecided. They are also among ``problems``.
    files_not_given: tuple[Problem, ...]
    notes: tuple[str, ...]
    # The files the record's stages kept, read once: the checks and the verification report both work from them.
    kept_files: KeptFiles
    verification: VerificationReport
    # The resources a runtime check's resolution files give, read once by the verification: ``None`` for a record of
    # another kind, when its integrity does not hold, or when the files do not give every resolution.
    resolutions: Resolutions | None
    # Whether the record was read from a record package, which lists its files in a manifest.
    has_manifest: bool
    # What is said of a run statement whose signature was not checked, because no signing keys file lists its key.
    statement_not_checked: str | None = None
    # What a reader is told about the age of the signing keys file.
    signing_keys_notes: tuple[str, ...] = ()
    # That the file lists as revoked a key one of the record's documents names, or ``None``.
    revoked_keys: str | None = None

    @property
    def not_decided(self) -> bool:
        """Whether the contract could not decide the record because a signing key or a file was not given."""
        return could_not_decide(self.verification)

    @property
    def not_given_words(self) -> NotGivenWords:
        """The words for why the record could not be decided. Only a record that was not decided has them."""
        reason = self.verification.properties.integrity.reason
        words = None if reason is None else NOT_GIVEN_WORDS.get(reason)
        if words is None:
            raise EvaluatorError(f"no words for a record that was not decided for {reason}")
        return words

    def not_given_cause(self, *, counted: bool = True, starts_sentence: bool = False) -> str:
        """Why the record could not be decided, as a clause without a full stop."""
        return self.not_given_words.cause(len(self.files_not_given), counted=counted, starts_sentence=starts_sentence)

    @property
    def integrity_detail(self) -> str:
        """What the contract says of the first thing that was not given."""
        return self.verification.properties.integrity.detail or ""

    @property
    def only_unchecked(self) -> bool:
        """Whether the record fails only because something could not be checked, and nothing was found wrong."""
        if self.not_decided:
            return self.statement_not_checked is not None or self.verification.trust_level.reason in NOT_GIVEN_RESULTS
        return self.statement_not_checked is not None and not self.problems

    def trust_reason_text(self, *, after_dash: bool = False, one_line: bool = False) -> str:
        """Why the record has its trust level, in the contract's words."""
        level = self.verification.trust_level
        return trust_reason(level.level, level.reason, after_dash=after_dash, one_line=one_line)

    @property
    def statement_refusal(self) -> str | None:
        """The sentence for a run statement that does not accept the record (it refused the record, did not check it,
        does not hold, or its signature was not checked), or ``None``."""
        if self.statement_not_checked is not None:
            return self.statement_not_checked
        level = self.verification.trust_level
        return trust_reason(level.level, level.reason) if level.reason in _STATEMENT_REFUSALS else None

    @property
    def statement_held_but_not_accepting(self) -> str | None:
        """The sentence for a run statement that does not accept a record that otherwise holds, or ``None`` when the
        generic sentence for a statement that does not hold is the right one."""
        level = self.verification.trust_level
        if level.reason == "run_statement_does_not_hold" and self.statement_not_checked is None:
            return None
        return self.statement_refusal

    @property
    def unit_records_failure(self) -> str | None:
        """The sentence for a record that disagrees with another record of its unit and run, or for which a file given
        for another accepted record of the unit is not that record, or ``None``."""
        level = self.verification.trust_level
        if level.reason not in UNIT_RECORDS_FAILURES:
            return None
        return f"Verification failed: {trust_reason(level.level, level.reason, after_dash=True, one_line=True)}."

    @property
    def refused_although_held(self) -> str | None:
        """For a record whose own checks hold and that fails all the same, why: the run statement or another record of
        its unit does not accept it, or the statement was not checked."""
        if self.problems or self.not_decided or self.exit_code is ExitCode.OK:
            return None
        return self.unit_records_failure or self.statement_held_but_not_accepting or STATEMENT_FAILED

    @property
    def outcome(self) -> Outcome:
        return "failed" if self.exit_code is not ExitCode.OK else "ok"

    @property
    def exit_code(self) -> ExitCode:
        """Exit 9 when the record does not hold together, when it could not be decided because something was not
        given, or when the run statement given does not accept it."""
        failed = self.problems or self.not_decided or self.verification.trust_level.reason in WITH_A_PROBLEM_REASONS
        return ExitCode.INTEGRITY_FAILED if failed else ExitCode.OK


def verify_record(
    record: Record,
    signing_keys_source: SigningKeysSource,
    statement: bytes | None,
    *,
    cited_files_hold: bool,
    compare_with: RecordsToCompare,
) -> VerifyReport:
    """Check ``record`` and have the contract's verifier report on it, with the run statement ``statement`` when one was
    given. The statement's signature is checked with ``signing_keys_source``.

    ``cited_files_hold`` says whether the caller found no problem of its own with the files the record cites: every one
    is held and is the file the record names. A caller that could not check that says false, and the record is then not
    trusted as one whose files were checked. ``record verify`` says true, because the record's own checks already read
    and check the cited files.

    ``compare_with`` holds the other records of the record's unit and run that were found. The verifier compares the
    record with them, and a disagreement fails the record. A caller that looked for none says ``NO_RECORDS_TO_COMPARE``.
    """
    return _verify(
        record,
        signing_keys_source,
        statement,
        own_checks(record, signing_keys_source),
        cited_files_hold,
        compare_with=compare_with,
        opened=True,
    )


def verify_unopened_record(
    record: Record, signing_keys_source: SigningKeysSource, statement: bytes | None
) -> VerifyReport:
    """The report for a record whose own integrity fails, made without opening any file it cites."""
    return _verify(
        record,
        signing_keys_source,
        statement,
        unopened_checks(record, signing_keys_source),
        False,
        compare_with=NO_RECORDS_TO_COMPARE,
        opened=False,
    )


def _verify(
    record: Record,
    signing_keys_source: SigningKeysSource,
    statement: bytes | None,
    checks: RecordChecks,
    cited_files_hold: bool,
    *,
    compare_with: RecordsToCompare,
    opened: bool,
) -> VerifyReport:
    """The contract's report on ``record``, made from ``checks``, its own checks. ``opened`` says whether the files the
    record cites were opened. When they were not, no file is reported as not given."""
    # A record's reader reads the file whenever one was given, also for the record of a local run.
    signing_keys_file = signing_keys_source.file()
    # The contract checks the kept files itself and returns what it found, so those checks run once. A problem it finds
    # in them never counts as one of the reader's own checks.
    try:
        verified = verification_report(
            record.car,
            checks.kept_files,
            **compare_with.verifier_arguments(),
            reader_checks_hold=cited_files_hold and not checks.problems,
            unpackaged_paths=record.unpackaged_paths,
            statement=statement,
            signing_keys_file=signing_keys_file,
            signature_check=es256_signature_verifies,
            verifier_version=__version__,
            verified_at=now_rfc3339_milliseconds(),
        )
    except RunStatementError as exc:
        if exc.reason in RUN_STATEMENT_DOES_NOT_HOLD:
            raise IntegrityError(
                f"The run statement given does not verify, or does not match this record: {str(exc).rstrip('.')}."
            ) from None
        raise InvalidInputError(f"The run statement given is not a run statement: {str(exc).rstrip('.')}.") from None
    except KeyNotHeldError:
        # A record whose integrity holds names only keys the signing keys file lists, so this is a break of the record.
        raise IntegrityError(
            "The record names a bundle signing key that the signing keys file does not list."
        ) from None
    except PackagedRecordError:
        # The packaged paths are already a problem of the record's own checks (``unpackaged_problems``), so the
        # statement cannot be compared with the record it names; the report is made without it.
        verified = verification_report(
            record.car,
            checks.kept_files,
            **NO_RECORDS_TO_COMPARE.verifier_arguments(),
            reader_checks_hold=False,
            unpackaged_paths=None,
            statement=None,
            signing_keys_file=signing_keys_file,
            signature_check=es256_signature_verifies,
            verifier_version=__version__,
            verified_at=now_rfc3339_milliseconds(),
        )
    verification = verified.report
    # The contract finds a problem in each file that was not given. When no file was opened, every one of those is only
    # that no file was opened, and the record's own integrity problems say why it fails.
    kept_problems = list(verified.kept_file_problems) if opened else []
    problems = [
        *checks.problems,
        *with_key_words(as_problems(record.car, kept_problems), record.car, signing_keys_source),
    ]
    not_given = tuple(problem for problem in problems if isinstance(problem.message, FileNotGiven))
    notes = list(checks.notes)
    if statement is None and record.car.run.opened_by == "server":
        notes.append(NO_STATEMENT_FOUND)
    storage_note = kept_file_storage_note(verification)
    if storage_note is not None:
        notes.append(storage_note)
    if not problems and verification.properties.evaluator_binary.state == "failed":
        notes.append(other_evaluator_named(record.car))
    built = VerifyReport(
        record.source,
        (),
        tuple(problems),
        not_given,
        tuple(notes),
        checks.kept_files,
        verification,
        resolutions_of(verified.resolutions_read),
        record.manifest is not None,
        statement_signature_not_checked(verification, statement),
        verification_file_notes(verification),
        None if signing_keys_file is None else revoked_keys_sentence(record.car, signing_keys_file.keys, statement),
    )
    return replace(built, claims=claims_of(record, built, signing_keys_file))
