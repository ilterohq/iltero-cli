"""Reading an audit package's archive into a private folder.

The contract's reader checks the archive against the signed list of files it holds. This module opens that reader with
the keys of the signing keys file. It writes the files under ``runs/`` and ``run-lists/`` to the folder it is given
while the reader checks them, and leaves the files the server added unwritten. The reader hashes those itself.

When the archive is refused, nothing it gave before is used: the caller removes the folder.
"""

from __future__ import annotations

import re
import shutil
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from iltero_schemas.audit_package import (
    MAX_AUDIT_PACKAGE_FILES,
    MAX_AUDIT_PACKAGE_STATEMENT_BYTES,
    MAX_AUDIT_PACKAGE_UNPACKED_BYTES,
    NOT_AN_AUDIT_PACKAGE,
    NOT_AN_UNSIGNED_AUDIT_PACKAGE,
    RUN_LISTS_FOLDER,
    RUNS_FOLDER,
    ArchiveIncompleteError,
    AuditPackageArchive,
    AuditPackageError,
    MissingFile,
    ReadAuditPackage,
    read_audit_package,
    read_unsigned_audit_package,
)
from iltero_schemas.audit_package.envelope import read_envelope
from iltero_schemas.audit_package.reasons import KEY_NOT_TRUSTED, PACKAGE_IS_SIGNED, PACKAGE_NOT_SIGNED
from iltero_schemas.models.common.fields import PATH_COMPONENT_PATTERN

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.bundle.trust import es256_signature_verifies
from iltero.assurance.car.audit_package.scratch_paths import hidden
from iltero.assurance.car.audit_package.signing_keys_report import signature_not_checked
from iltero.core.archive import write_listed_file
from iltero.core.exceptions import IntegrityError, RecordNotSavedError, UsageError
from iltero.core.exit_codes import ExitCode
from iltero.core.fs import open_ro

# The name the scratch folder of this command starts with.
SCRATCH_LABEL: Final = "audit-package"
# The reasons the CLI gives, beside the contract's, when it cannot unpack a package.
TOO_MANY_FILES: Final = "too_many_files"
TOO_MANY_BYTES: Final = "too_many_bytes"
NOT_READ_TO_ITS_END: Final = "archive_not_read_to_its_end"
FILE_CANNOT_BE_UNPACKED: Final = "file_cannot_be_unpacked"
CLI_REASONS: Final = frozenset({TOO_MANY_FILES, TOO_MANY_BYTES, NOT_READ_TO_ITS_END, FILE_CANNOT_BE_UNPACKED})
# What a refusal says when the archive is the other kind of package than the one the command was asked to read.
NOT_SIGNED_MESSAGE: Final = (
    "The audit package is not signed. Add --unsigned to read it without the server's word for the package."
)
SIGNED_MESSAGE: Final = "The audit package is signed. Remove --unsigned to read it."
_KIND_MESSAGES: Final = {PACKAGE_NOT_SIGNED: NOT_SIGNED_MESSAGE, PACKAGE_IS_SIGNED: SIGNED_MESSAGE}
# Each part of a listed path is a plain name; the contract allows an ``@`` there.
PACKAGE_COMPONENT: Final = re.compile(PATH_COMPONENT_PATTERN)


class AuditPackageRefusedError(Exception):
    """The archive is not an audit package this command accepts.

    ``reason`` is the contract's code, or one of the CLI's own (``CLI_REASONS``) for a package the CLI cannot unpack,
    and ``missing`` the listed files an incomplete archive does not hold. ``unsigned`` says which kind of package was
    being read. The exit code is 5 when the first file is not a statement of the kind being read this version reads
    (a signed package given with --unsigned is one), and 9 for everything else.

    It is not an ``IlteroError``, whose classes each exit with one code: a refusal carries its code with it. The
    command catches it and exits with that code. If it ever escaped, the CLI would treat it as unexpected (exit 4).
    """

    def __init__(
        self, reason: str, message: str, code: ExitCode, *, unsigned: bool, missing: tuple[MissingFile, ...] = ()
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.code = code
        self.unsigned = unsigned
        self.missing = missing
        # When the server signed the package, set when its statement was verified before the package was refused.
        self.signed_at: str | None = None

    @classmethod
    def of(
        cls, error: AuditPackageError, code: ExitCode, *, unsigned: bool, message: str | None = None
    ) -> AuditPackageRefusedError:
        """The refusal of the contract's reader, said in ``message`` when the CLI has its own words for it."""
        missing = tuple(error.missing) if isinstance(error, ArchiveIncompleteError) else ()
        if message is None:
            message = _KIND_MESSAGES.get(error.reason, str(error))
        return cls(error.reason, message, code, unsigned=unsigned, missing=missing)

    @classmethod
    def by_the_cli(cls, reason: str, message: str, *, unsigned: bool) -> AuditPackageRefusedError:
        """A package the contract's reader accepted so far and the CLI cannot unpack."""
        return cls(reason, message, ExitCode.INTEGRITY_FAILED, unsigned=unsigned)


@dataclass(frozen=True)
class UnpackedPackage:
    """An accepted audit package, signed or unsigned, and the folder that holds the files under ``runs/`` and
    ``run-lists/``."""

    package: ReadAuditPackage
    folder: Path


def _refusal_code(error: AuditPackageError, *, unsigned: bool) -> ExitCode:
    """5 when the file is not a statement of the kind being read, or is a signed package read as an unsigned one,
    else 9."""
    if unsigned:
        invalid = error.reason in NOT_AN_UNSIGNED_AUDIT_PACKAGE or error.reason == PACKAGE_IS_SIGNED
    else:
        invalid = error.reason in NOT_AN_AUDIT_PACKAGE
    return ExitCode.INVALID_INPUT if invalid else ExitCode.INTEGRITY_FAILED


def _check_free_space(folder: Path, needed: int) -> None:
    free = shutil.disk_usage(folder).free
    if needed > free:
        raise RecordNotSavedError(
            f"The scratch folder has {free} bytes free, and the files to unpack from the audit package "
            f"require {needed}. Use --scratch-dir to name a folder that has room."
        )


def _statement_bytes(path: Path) -> bytes | None:
    """The bytes of the archive's first file, which the contract's reader has just refused for its key, or ``None``."""
    try:
        with open_ro(path) as handle, tarfile.open(fileobj=handle, mode="r|gz") as archive:
            member = archive.next()
            if member is None or member.size > MAX_AUDIT_PACKAGE_STATEMENT_BYTES:
                return None
            content = archive.extractfile(member)
            return None if content is None else content.read()
    except (OSError, EOFError, tarfile.TarError):
        return None


def _unpack_run_files(archive: AuditPackageArchive, folder: Path, *, unsigned: bool) -> None:
    """Write the files under ``runs/`` and ``run-lists/`` of ``archive`` to ``folder``."""
    package = archive.package
    unpacked_prefixes = (f"{RUNS_FOLDER}/", f"{RUN_LISTS_FOLDER}/")
    _check_free_space(
        folder,
        sum(file.size for file in package.statement.subject if file.name.startswith(unpacked_prefixes)),
    )
    written = 0
    count = 0
    try:
        for file in archive.files():
            if not file.path.startswith(unpacked_prefixes):
                continue
            count += 1
            written += file.size
            if count > MAX_AUDIT_PACKAGE_FILES:
                raise AuditPackageRefusedError.by_the_cli(
                    TOO_MANY_FILES,
                    "The audit package holds more files than an audit package may hold.",
                    unsigned=unsigned,
                )
            if written > MAX_AUDIT_PACKAGE_UNPACKED_BYTES:
                raise AuditPackageRefusedError.by_the_cli(
                    TOO_MANY_BYTES,
                    "The files of the audit package come to more bytes than an audit package may hold.",
                    unsigned=unsigned,
                )
            try:
                write_listed_file(folder, file.path, file.chunks, size=file.size, component=PACKAGE_COMPONENT)
            except (IntegrityError, UsageError) as exc:
                raise AuditPackageRefusedError.by_the_cli(
                    FILE_CANNOT_BE_UNPACKED, hidden(exc.message, folder), unsigned=unsigned
                ) from None
            except RecordNotSavedError as exc:
                raise RecordNotSavedError(hidden(exc.message, folder)) from None
    except AuditPackageError as error:
        raise AuditPackageRefusedError.of(error, ExitCode.INTEGRITY_FAILED, unsigned=unsigned) from None
    if not archive.complete:
        raise AuditPackageRefusedError.by_the_cli(
            NOT_READ_TO_ITS_END, "The CLI did not read the archive of the audit package to its end.", unsigned=unsigned
        )


def unpack_audit_package(
    path: Path, folder: Path, signing_keys_source: SigningKeysSource, *, unsigned: bool
) -> UnpackedPackage:
    """Read the archive at ``path`` and write the files under ``runs/`` and ``run-lists/`` to ``folder``, which is
    empty and private.

    A signed package has its statement verified against ``signing_keys_source``. With ``unsigned``, only an unsigned
    package is read, and no signature is checked. A refusal raises ``AuditPackageRefusedError``."""
    file_given = signing_keys_source.required_file()
    keys = file_given.keys
    with open_ro(path) as handle:
        try:
            if unsigned:
                archive = read_unsigned_audit_package(handle)
            else:
                archive = read_audit_package(handle, keys, es256_signature_verifies)
        except AuditPackageError as error:
            said = None
            if error.reason == KEY_NOT_TRUSTED:
                said = signature_not_checked("audit package", file_given, read_envelope, _statement_bytes(path))
            code = _refusal_code(error, unsigned=unsigned)
            raise AuditPackageRefusedError.of(error, code, unsigned=unsigned, message=said) from None
        package = archive.package
        try:
            _unpack_run_files(archive, folder, unsigned=unsigned)
        except AuditPackageRefusedError as refusal:
            if package.signed:
                refusal.signed_at = package.predicate.issued_at
            raise
    return UnpackedPackage(package, folder)
