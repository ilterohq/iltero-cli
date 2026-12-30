"""Checking the run lists a reader holds for one organization, with the run statements and records given beside
them."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.run_list import month_label
from iltero_schemas.run_list import (
    RunListProblem,
    VerifiedRunList,
    listed_record_problems,
    listed_statement_problems,
    run_list_chain_problems,
)
from iltero_schemas.run_list.held import run_lists_by_month
from iltero_schemas.run_list.reasons import RUN_LIST_OF_ANOTHER_ORGANIZATION, RUN_LIST_OF_ANOTHER_SERVER
from iltero_schemas.statement import (
    RUN_STATEMENT_DOES_NOT_HOLD,
    RunStatementError,
    VerifiedRunStatement,
    verify_run_statement,
)
from iltero_schemas.statement.envelope import read_envelope
from iltero_schemas.statement.reasons import KEY_NOT_TRUSTED
from iltero_schemas.trust import SigningKeysFile

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.bundle.trust import es256_signature_verifies
from iltero.assurance.car.audit_package.signing_keys_report import signature_not_checked
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.not_given import not_given_sentences
from iltero.assurance.car.run_list.coverage import InputCoverage, record_coverage, statement_coverage
from iltero.assurance.car.run_list.read import ReadRunList, read_run_list_file
from iltero.assurance.car.run_statement_file import statement_bytes
from iltero.assurance.car.signer import statement_signed_at
from iltero.assurance.car.verify import check_record
from iltero.assurance.run.explain import plural
from iltero.core.exceptions import IlteroError
from iltero.core.exit_codes import ExitCode, highest

# The problems about a run list of another organization or server, which only the chain reports.
FOREIGN_LIST_REASONS = frozenset({RUN_LIST_OF_ANOTHER_ORGANIZATION, RUN_LIST_OF_ANOTHER_SERVER})


@dataclass(frozen=True)
class InputRefusal:
    """A run statement or a record given beside the run lists that cannot be used: where it was, why, and the exit
    code."""

    shown_as: str
    reason: str | None
    message: str
    code: ExitCode
    # Whether a record was not checked, because a signing key or a file it needs was not given.
    not_checked: bool = False


@dataclass(frozen=True)
class RunListsResult:
    """What was found of the run lists given and of the run statements and records checked against them."""

    organization_id: str
    # The signing keys file the lists and run statements were checked with, and when the check was made.
    signing_keys_file: SigningKeysFile
    checked_at: datetime
    # The server the lists were checked for. The command is not given one: it is the server of the organization's
    # earliest run list, or ``None`` when no run list of the organization is held.
    server: str | None
    lists: tuple[ReadRunList, ...]
    refused_inputs: tuple[InputRefusal, ...]
    coverage: tuple[InputCoverage, ...]
    chain_problems: tuple[RunListProblem, ...]
    statement_problems: tuple[RunListProblem, ...]
    statement_notes: tuple[RunListProblem, ...]
    record_problems: tuple[RunListProblem, ...]
    # When the server signed each run statement given that verified.
    statements_signed_at: tuple[str, ...]

    @property
    def problems(self) -> tuple[RunListProblem, ...]:
        return (*self.chain_problems, *self.statement_problems, *self.record_problems)

    @property
    def not_compared(self) -> bool:
        """Whether a run statement or a record was not compared with the run list of a month it belongs to."""
        return any(each.not_compared for each in self.coverage)

    @property
    def exit_code(self) -> ExitCode:
        codes = [ExitCode.OK]
        codes += [read.refusal.code for read in self.lists if read.refusal is not None and is_failed(read, self.lists)]
        codes += [refused.code for refused in self.refused_inputs]
        if self.problems:
            codes.append(ExitCode.INTEGRITY_FAILED)
        if self.not_compared:
            codes.append(ExitCode.COVERAGE_GAP)
        return highest(codes)


def is_failed(read: ReadRunList, lists: Sequence[ReadRunList]) -> bool:
    """Whether the file is refused. A run list signed with a revoked key is not, when a verified run list in ``lists``
    names it, by its digest, as the run list it replaces: it is read only to compare with that one."""
    if read.refusal is None:
        return False
    if read.compared is None:
        return True
    return not any(
        other.verified is not None
        and other.verified.statement.predicate.replaces is not None
        and other.verified.statement.predicate.replaces.digest == read.compared.digest
        for other in lists
    )


def _statement(path: Path, signing_keys_source: SigningKeysSource) -> VerifiedRunStatement | InputRefusal:
    shown_as = str(path)
    data = None
    file = signing_keys_source.required_file()
    try:
        data = statement_bytes(path)
        return verify_run_statement(data, file.keys, es256_signature_verifies)
    except RunStatementError as exc:
        code = ExitCode.INTEGRITY_FAILED if exc.reason in RUN_STATEMENT_DOES_NOT_HOLD else ExitCode.INVALID_INPUT
        message = str(exc)
        if exc.reason == KEY_NOT_TRUSTED:
            message = signature_not_checked("run statement", file, read_envelope, data)
        return InputRefusal(shown_as, exc.reason, message, code)
    except IlteroError as exc:
        return InputRefusal(shown_as, None, exc.message, exc.code)


def _record(path: Path, signing_keys_source: SigningKeysSource) -> CAR | InputRefusal:
    """The record at ``path`` when its own checks hold. A record that does not hold says nothing of its run."""
    try:
        record = load_record(path)
    except IlteroError as exc:
        return InputRefusal(str(path), None, exc.message, exc.code)
    # The record's files may sit above the path given, so the signing keys file is kept apart from their folder too.
    # A refusal of the file stops the whole command.
    signing_keys_source.keep_apart_from(record.root)
    try:
        problems = check_record(record, signing_keys_source).problems
    except IlteroError as exc:
        return InputRefusal(str(path), None, exc.message, exc.code)
    if problems:
        not_given = not_given_sentences(problems, record.car, signing_keys_source)
        counted = plural(len(problems), "problem", "problems")
        first = str(problems[0]).rstrip(".")
        message = f"The record does not verify. It has {counted}. The first is {first}."
        if not_given is not None:
            message = " ".join((*not_given, "The record was not compared with a run list."))
        return InputRefusal(str(path), None, message, ExitCode.INTEGRITY_FAILED, not_checked=not_given is not None)
    return record.car


def _not_of_the_organization(lists: Sequence[VerifiedRunList]) -> tuple[RunListProblem, ...]:
    """The problem of each run list when none of them is of the organization the lists are checked for."""
    return tuple(
        RunListProblem(
            RUN_LIST_OF_ANOTHER_ORGANIZATION,
            f"The run list for {month_label(each.statement.predicate.period_start)} belongs to a different "
            "organization than the one given with --organization.",
        )
        for each in lists
    )


def check_run_lists(
    files: Sequence[Path],
    statements: Sequence[Path],
    records: Sequence[Path],
    signing_keys_source: SigningKeysSource,
    organization_id: str,
) -> RunListsResult:
    """Read and verify each run list in ``files``, check them against each other and against ``organization_id``, then
    check the run statements and records against them. A file that cannot be used is shown with its reason and does
    not stop the others."""
    # A missing or refused signing keys file stops the command before any input is read.
    file = signing_keys_source.required_file()
    checked_at = datetime.now(UTC)
    lists = tuple(read_run_list_file(path, signing_keys_source) for path in files)
    verified = [read.verified for read in lists if read.verified is not None]
    compared = [read.compared for read in lists if read.compared is not None]
    ours = sorted(
        (each for each in verified if each.statement.predicate.organization_id == organization_id),
        key=lambda each: each.statement.predicate.period_start,
    )
    others = [each for each in verified if each not in ours]
    # The chain checks every list against the first, so a list of the organization comes first.
    chain = tuple(run_list_chain_problems([*ours, *others], compared)) if ours else _not_of_the_organization(others)
    read_statements = [(path, _statement(path, signing_keys_source)) for path in statements]
    read_records = [(path, _record(path, signing_keys_source)) for path in records]
    refused = tuple(each for _, each in (*read_statements, *read_records) if isinstance(each, InputRefusal))
    good_statements = [(path, each) for path, each in read_statements if not isinstance(each, InputRefusal)]
    good_records = [(path, each) for path, each in read_records if not isinstance(each, InputRefusal)]
    signed_at = tuple(statement_signed_at(each.statement.predicate) for _, each in good_statements)
    if not ours:
        # No run list is held for the organization, so no input can be compared with one.
        none_held = (
            *(statement_coverage(str(path), each, {}) for path, each in good_statements),
            *(record_coverage(str(path), each, {}) for path, each in good_records),
        )
        return RunListsResult(
            organization_id, file, checked_at, None, lists, refused, none_held, chain, (), (), (), signed_at
        )
    server = ours[0].statement.predicate.server
    held_lists = [each for each in ours if each.statement.predicate.server == server]
    held, _ = run_lists_by_month(held_lists, organization_id, server)
    found = listed_statement_problems(
        held_lists, [each for _, each in good_statements], organization_id=organization_id, server=server
    )
    record_problems = listed_record_problems(
        held_lists, [each for _, each in good_records], organization_id=organization_id, server=server
    )
    coverage = (
        *(statement_coverage(str(path), each, held) for path, each in good_statements),
        *(record_coverage(str(path), each, held) for path, each in good_records),
    )
    return RunListsResult(
        organization_id,
        file,
        checked_at,
        server,
        lists,
        refused,
        coverage,
        chain,
        tuple(each for each in found.problems if each.reason not in FOREIGN_LIST_REASONS),
        tuple(found.notes),
        tuple(each for each in record_problems if each.reason not in FOREIGN_LIST_REASONS),
        signed_at,
    )
