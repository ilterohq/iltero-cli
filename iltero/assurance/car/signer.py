"""Which key signed a document, which signing keys file lists it, and what a reader is told about that file."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from iltero_schemas.models.common.fields import nanoseconds_between
from iltero_schemas.models.common.report_trust import ReportedSigningKeysFile
from iltero_schemas.models.common.run_statement import RunClosePredicate
from iltero_schemas.models.common.verification import VerificationReport
from iltero_schemas.signing.envelope import Envelope
from iltero_schemas.trust import KEY_ID_PATTERN, SigningKey, SigningKeysFile

from iltero.assurance.bundle.signing_keys import SigningKeysSource, signing_keys_file_expired

NO_FILE_GIVEN = "none given"
NO_EXPIRY_DATE = "The signing keys file given has no expiry date."


@dataclass(frozen=True)
class Signer:
    """The key that signed a document, and the signing keys file the command checked the signature with."""

    key_id: str
    file: SigningKeysFile


def signer_of(key: SigningKey, source: SigningKeysSource) -> Signer:
    """Who signed, for the key ``key`` of the command's signing keys file."""
    return Signer(key.key_id, source.required_file())


def envelope_key_id(read_envelope: Callable[[bytes], Envelope], data: bytes | None) -> str | None:
    """The id of the key the envelope ``data`` names, or ``None`` when it cannot be shown. Nothing has verified it."""
    if data is None:
        return None
    try:
        key_id = read_envelope(data).key_id
    except ValueError:
        return None
    return key_id if re.fullmatch(KEY_ID_PATTERN, key_id) else None


def reported(file: SigningKeysFile | None) -> ReportedSigningKeysFile | None:
    """The contract's description of ``file``, or ``None`` when none was given."""
    if file is None:
        return None
    return ReportedSigningKeysFile(
        operator=file.operator,
        server=file.server,
        issued_at=file.issued_at,
        expires_at=file.expires_at,
        digest=file.file_digest,
    )


def signing_keys_file_words(file: ReportedSigningKeysFile | None) -> str:
    """The signing keys file a command was given, in words, for output that names no signer."""
    if file is None:
        return NO_FILE_GIVEN
    expiry = "has no expiry date" if file.expires_at is None else f"expires at {file.expires_at}"
    return (
        f"The file given is for the server {file.server} and names {file.operator} as its operator. It was issued at "
        f"{file.issued_at}, {expiry} and has the digest {file.digest}."
    )


def signing_keys_file_line(file: ReportedSigningKeysFile | None) -> str:
    return f"Signing keys file: {signing_keys_file_words(file)}"


def statement_signed_at(predicate: RunClosePredicate) -> str:
    """When the server signed a run statement: when it re-issued it, or else when the run ended."""
    return predicate.reissued_at or predicate.run.ended_at


def signing_keys_file_notes(
    file: ReportedSigningKeysFile | None, *, checked_at: str, signed_at: Sequence[str], signature_verified: bool
) -> list[str]:
    """What a reader is told about the age of the signing keys file. None of these changes a result.

    ``checked_at`` is when the check was made. ``signed_at`` holds the times the server signed the documents that were
    checked. ``signature_verified`` says whether a key of the file verified a signature. A file that expired before the
    check is said to have. A file with no expiry date is named as such where its key signed. A file issued before a
    document it checks was signed is named too.
    """
    if file is None:
        return []
    notes: list[str] = []
    if file.expires_at is None:
        if signature_verified:
            notes.append(NO_EXPIRY_DATE)
    elif nanoseconds_between(file.expires_at, checked_at) >= 0:
        notes.append(signing_keys_file_expired(file, downloaded_from=None))
    if any(nanoseconds_between(file.issued_at, each) > 0 for each in signed_at):
        notes.append(
            f"The signing keys file given was issued at {file.issued_at}, before a document it checks was signed. A "
            "key withdrawn since then is not known from this file."
        )
    return notes


def verification_file_notes(verification: VerificationReport) -> tuple[str, ...]:
    """The notes on the signing keys file a record's verification was given."""
    signed = verification.trust_root is not None
    statement = verification.run_statement
    signed_at: list[str] = []
    if signed and statement is not None and statement.run is not None:
        # A re-issued statement was signed when the server re-issued it. Any other was signed when the run ended.
        signed_at.append(statement.run.ended_at if statement.replaces is None else statement.replaces.reissued_at)
    return tuple(
        signing_keys_file_notes(
            verification.signing_keys_file,
            checked_at=verification.metadata.verified_at,
            signed_at=signed_at,
            signature_verified=signed,
        )
    )
