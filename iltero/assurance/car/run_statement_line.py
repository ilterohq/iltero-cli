"""The run statement line of ``record verify``, and the note on the storage of a run's kept files.

Every sentence here says what the run statement says. The CLI does not say it of its own knowledge.
"""

from __future__ import annotations

import re

from iltero_schemas.models.common.report_trust import WITH_A_PROBLEM_REASONS
from iltero_schemas.models.common.report_trust_agreement import statement_key_not_held
from iltero_schemas.models.common.verification import VerificationReport
from iltero_schemas.statement import read_envelope
from iltero_schemas.trust.keys import KEY_ID_PATTERN

from iltero.assurance.bundle.signing_keys import SIGNING_KEYS_FILE_OPTION, SIGNING_KEYS_FILE_SETTING
from iltero.assurance.car.records_to_compare import UNIT_RECORDS_FAILURES
from iltero.assurance.car.report.display import (
    in_sentence,
    kept_file_storage_not_attested_note,
    reissued_run_statement,
    scanner_results_counted_sentence,
    trust_reason,
)
from iltero.assurance.run.explain import stage_word

NO_STATEMENT = "NONE GIVEN — no run statement was read"
STATEMENT_HOLDS = "HOLDS — it lists this record as {listed_as}"
STATEMENT_FAILS = "DOES NOT HOLD — {problems}"
STATEMENT_NOT_CHECKED = "NOT CHECKED — {sentence}"
NOT_CHECKED_NO_FILE = (
    "The run statement's signature was not checked, because no signing keys file was given. The statement names {key} "
    "as its signer. Give the signing keys file of the server that opened the run with {option} or {setting}. The "
    "statement may not be the server's, so do not rely on it unless a file from the server's operator lists that key."
)
NOT_CHECKED_KEY_NOT_LISTED = (
    "The run statement's signature was not checked, because the signing keys file for {server} does not list {key}, "
    "which the statement names as its signer. The file may be another server's or an earlier issue, or the statement "
    "may not be the server's. Do not rely on the statement unless a file from the server's operator lists that key."
)
# A statement's key id is text anyone can write. One that no signing keys file could list is not repeated.
UNNAMED_KEY = "a key id that no signing keys file can list"
# What the line says when a statement that verified does not hold and lists no problem of its own.
STATEMENT_DOES_NOT_HOLD = "the run statement given could not be verified, or does not match this record"
NOT_COMPARED = ". Not compared, because the record keeps no copy: {parts}"


def statement_signature_not_checked(verification: VerificationReport, statement: bytes | None) -> str | None:
    """What is said when the only problem of the run statement ``statement`` is that the signing keys file does not list
    its key, or that no file was given. ``None`` in every other case. This is the one place that decides it."""
    found = verification.run_statement
    if statement is None or not statement_key_not_held(found):
        return None
    key_id = read_envelope(statement).key_id
    key = f"key {key_id}" if re.fullmatch(KEY_ID_PATTERN, key_id) else UNNAMED_KEY
    file = verification.signing_keys_file
    if file is None:
        return NOT_CHECKED_NO_FILE.format(key=key, option=SIGNING_KEYS_FILE_OPTION, setting=SIGNING_KEYS_FILE_SETTING)
    return NOT_CHECKED_KEY_NOT_LISTED.format(server=file.server, key=key)


def statement_line(verification: VerificationReport, not_checked: str | None = None) -> str:
    """The run statement's line. ``not_checked`` is what ``statement_signature_not_checked`` said of it."""
    found = verification.run_statement
    if found is None:
        return NO_STATEMENT
    if not_checked is not None:
        return STATEMENT_NOT_CHECKED.format(sentence=in_sentence(not_checked))
    if found.problems:
        return STATEMENT_FAILS.format(problems="; ".join(in_sentence(problem.sentence) for problem in found.problems))
    level = verification.trust_level
    if level.reason == "run_statement_does_not_hold":
        return STATEMENT_FAILS.format(problems=STATEMENT_DOES_NOT_HOLD)
    if level.reason in WITH_A_PROBLEM_REASONS - UNIT_RECORDS_FAILURES:
        # A disagreement between records, or a wrong file given for another record, is not a fault of the statement,
        # which accepts this record. The trust level line says it.
        return STATEMENT_FAILS.format(problems=trust_reason(level.level, level.reason, after_dash=True, one_line=True))
    held = STATEMENT_HOLDS.format(listed_as=found.listed_as)
    if found.not_compared:
        parts = ", ".join(f"{stage_word(part.stage)} {part.part.replace('_', ' ')}" for part in found.not_compared)
        held += NOT_COMPARED.format(parts=parts)
    if found.replaces is not None:
        replaced = found.replaces
        held += ". " + reissued_run_statement(
            replaced.reason, replaced.digest, replaced.key_id, replaced.reissued_at, one_line=True
        )
    if found.scanner_results_counted is not None:
        held += ". " + scanner_results_counted_sentence(found.scanner_results_counted, one_line=True)
    return held


def kept_file_storage_note(verification: VerificationReport) -> str | None:
    """The contract's sentence for a run whose kept file storage the run statement says was not attested or was not
    connected, and ``None`` when no statement was read or the storage was attested."""
    found = verification.run_statement
    if found is None or found.run is None:
        return None
    storage = found.run.kept_file_storage
    return kept_file_storage_not_attested_note(storage.state, storage.problem)
