"""Showing why an audit package was refused, as text for a person or JSON for a script."""

from __future__ import annotations

from datetime import datetime

from iltero_schemas.trust import SigningKeysFile

from iltero.assurance.car.audit_package.package_files import time_text
from iltero.assurance.car.audit_package.read import AuditPackageRefusedError
from iltero.assurance.car.audit_package.signing_keys_report import signing_keys_file_json
from iltero.assurance.car.signer import reported, signing_keys_file_line, signing_keys_file_notes
from iltero.core.console import print_error, print_error_detail, print_json

_ARTICLE = {"signed": "a", "unsigned": "an"}


def _read_as(error: AuditPackageRefusedError) -> str:
    """Which kind of package the command was reading when it refused the archive."""
    return "unsigned" if error.unsigned else "signed"


def _refusal_notes(error: AuditPackageRefusedError, file: SigningKeysFile, checked_at: datetime) -> list[str]:
    """The notes on the signing keys file of a refused package. A package whose statement was verified before it was
    refused says when it was signed."""
    return signing_keys_file_notes(
        reported(file),
        checked_at=time_text(checked_at),
        signed_at=[] if error.signed_at is None else [error.signed_at],
        signature_verified=error.signed_at is not None,
    )


def render_refusal_text(error: AuditPackageRefusedError, file: SigningKeysFile, checked_at: datetime) -> None:
    """The refusal on stderr, and each listed file the archive does not hold, in the statement's order."""
    print_error(error.message)
    print_error_detail(f"The command was reading {_ARTICLE[_read_as(error)]} {_read_as(error)} audit package.")
    for missing in error.missing:
        print_error_detail(f"{missing.path} {missing.digest} {missing.size}")
    print_error_detail(signing_keys_file_line(reported(file)))
    for note in _refusal_notes(error, file, checked_at):
        print_error_detail(note)


def render_refusal_json(
    error: AuditPackageRefusedError, shown_as: str, file: SigningKeysFile, checked_at: datetime
) -> None:
    """A refused archive as one JSON document: the reason, the sentence and the files the archive lacks."""
    missing = [{"path": f.path, "digest": f.digest, "size": f.size} for f in error.missing]
    print_json(
        {
            "package": {"path": shown_as},
            "signing_keys_file": signing_keys_file_json(file),
            "signing_keys_file_notes": _refusal_notes(error, file, checked_at),
            "refusal": {
                "reason": error.reason,
                "message": error.message,
                "read_as": _read_as(error),
                "missing_files": missing,
            },
        }
    )
