"""Reading one run list: verified, read only to compare with its re-issue, or refused."""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from pathlib import Path

from iltero_schemas.run_list import (
    MAX_RUN_LIST_STATEMENT_BYTES,
    NOT_A_RUN_LIST,
    ComparedRunList,
    RunListError,
    VerifiedRunList,
    read_run_list_for_comparison,
    verify_run_list,
)
from iltero_schemas.run_list.envelope import read_envelope
from iltero_schemas.statement.reasons import KEY_NOT_TRUSTED, KEY_REVOKED

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.bundle.trust import es256_signature_verifies
from iltero.assurance.car.audit_package.signing_keys_report import signature_not_checked
from iltero.assurance.car.signer import Signer, signer_of
from iltero.core.exceptions import InvalidInputError
from iltero.core.exit_codes import ExitCode
from iltero.core.fs import read_capped

# The reason shown when the file cannot be read at all.
FILE_NOT_READ = "file_not_read"


@dataclass(frozen=True)
class RunListRefusal:
    """Why a file is not a run list this command relies on: the reason, the sentence, and the exit code."""

    reason: str
    message: str
    code: ExitCode


@dataclass(frozen=True)
class ReadRunList:
    """What was found of one file. At most one of ``verified``, ``compared`` and ``refusal`` is set, except that a run
    list whose key is revoked has both ``compared`` and the ``refusal`` that says so."""

    shown_as: str
    verified: VerifiedRunList | None = None
    compared: ComparedRunList | None = None
    refusal: RunListRefusal | None = None
    signer: Signer | None = None

    @property
    def held(self) -> VerifiedRunList | ComparedRunList | None:
        """The run list as read, whether it is relied on or only read to compare."""
        return self.verified if self.verified is not None else self.compared


def refusal_of(error: RunListError) -> RunListRefusal:
    """5 when the bytes are not a run list at all, else 9."""
    code = ExitCode.INVALID_INPUT if error.reason in NOT_A_RUN_LIST else ExitCode.INTEGRITY_FAILED
    return RunListRefusal(error.reason, str(error), code)


def verify_run_list_bytes(data: bytes, shown_as: str, signing_keys_source: SigningKeysSource) -> ReadRunList:
    """The result of verifying the envelope ``data`` against ``signing_keys_source``. A run list signed with a revoked
    key is read again only to compare it with its re-issue, and is still refused."""
    file = signing_keys_source.required_file()
    keys = file.keys
    try:
        verified = verify_run_list(data, keys, es256_signature_verifies)
    except RunListError as error:
        refusal = refusal_of(error)
        if error.reason == KEY_NOT_TRUSTED:
            message = signature_not_checked("run list", file, read_envelope, data)
            refusal = dataclasses.replace(refusal, message=message)
        if error.reason != KEY_REVOKED:
            return ReadRunList(shown_as, refusal=refusal)
        try:
            compared = read_run_list_for_comparison(data, keys, es256_signature_verifies)
        except RunListError as again:
            return ReadRunList(shown_as, refusal=refusal_of(again))
        return ReadRunList(
            shown_as, compared=compared, refusal=refusal, signer=signer_of(compared.key, signing_keys_source)
        )
    return ReadRunList(shown_as, verified=verified, signer=signer_of(verified.key, signing_keys_source))


def read_run_list_file(path: Path, signing_keys_source: SigningKeysSource) -> ReadRunList:
    """Read the file at ``path`` and verify it. A file that cannot be read, or is too large, is refused."""
    shown_as = str(path)
    try:
        data = read_capped(path, MAX_RUN_LIST_STATEMENT_BYTES)
    except InvalidInputError as exc:
        return ReadRunList(shown_as, refusal=RunListRefusal(FILE_NOT_READ, exc.message, ExitCode.INVALID_INPUT))
    return verify_run_list_bytes(data, shown_as, signing_keys_source)
