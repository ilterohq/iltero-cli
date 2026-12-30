"""Copying a downloaded file into a private folder, checked against its expected digest and size as it is copied."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import BinaryIO

from iltero.core.exceptions import IntegrityError, RecordNotSavedError
from iltero.core.fs import open_ro

# How much of a file is copied at a time.
_CHUNK_BYTES = 1024 * 1024
# A copied file: only its owner may read or change it.
_PRIVATE_FILE_MODE = 0o600


def copy_checked(source: Path, target: Path, *, expected_sha256: str, max_bytes: int) -> None:
    """Copy ``source`` to the new private file ``target``, refusing it unless it holds at most ``max_bytes`` and has
    the SHA-256 digest ``expected_sha256``.

    The copy never replaces a file already at ``target``. A refused or failed copy is removed.
    """
    with open_ro(source) as raw:
        try:
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), _PRIVATE_FILE_MODE)
        except OSError as exc:
            raise RecordNotSavedError(f"The CLI cannot create {target.name}: {exc.strerror}.") from exc
        try:
            actual = _copy_into(raw, fd, source.name, max_bytes)
        except BaseException:
            target.unlink(missing_ok=True)
            raise
    if actual != expected_sha256:
        target.unlink(missing_ok=True)
        raise IntegrityError(
            f"The file {source.name} does not have the expected digest. Its digest is sha256:{actual}."
        )


def _copy_into(raw: BinaryIO, fd: int, name: str, max_bytes: int) -> str:
    """Stream ``raw`` into the open file ``fd``; return the SHA-256 digest of what was copied."""
    digest = hashlib.sha256()
    size = 0
    try:
        # Closing the file writes the last part of it, so that can fail on a full disk too.
        with os.fdopen(fd, "wb") as out:
            while chunk := raw.read(_CHUNK_BYTES):
                size += len(chunk)
                if size > max_bytes:
                    raise IntegrityError(f"The file {name} is larger than {max_bytes} bytes.")
                digest.update(chunk)
                out.write(chunk)
    except OSError as exc:
        raise RecordNotSavedError(f"The CLI cannot copy {name}: {exc.strerror}.") from exc
    return digest.hexdigest()
