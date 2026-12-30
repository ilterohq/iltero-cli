"""What the audit and storage outputs say of the signing keys file a command was given, and of a signature that the
file has no key for."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from iltero_schemas.signing.envelope import Envelope
from iltero_schemas.statement.reasons import KEY_NOT_TRUSTED
from iltero_schemas.trust import SigningKeysFile

from iltero.assurance.car.signer import envelope_key_id, reported


def signing_keys_file_json(file: SigningKeysFile | None) -> dict[str, Any] | None:
    """The contract's description of the signing keys file, or ``None`` when none was given."""
    found = reported(file)
    return None if found is None else found.model_dump(mode="json")


def refusal_verb(reason: str | None) -> str:
    """What a line says of a file that was not accepted. A file whose key is not listed was not checked, so it is not
    said to be refused."""
    return "was not checked" if reason == KEY_NOT_TRUSTED else "is refused"


def signature_not_checked(
    document: str, file: SigningKeysFile, read_envelope: Callable[[bytes], Envelope], data: bytes | None
) -> str:
    """Said when ``file`` does not list the key that the envelope ``data`` of ``document`` names."""
    key_id = envelope_key_id(read_envelope, data)
    named = "the key that signed it" if key_id is None else f"key {key_id}, which it names as its signer"
    return (
        f"The signature of this {document} was not checked, because the signing keys file given for {file.server} "
        f"(issued at {file.issued_at}, digest {file.file_digest}) does not list {named}. Do not rely on this "
        f"{document}. Ask the server's operator for the current signing keys file, and whether the key is theirs."
    )
