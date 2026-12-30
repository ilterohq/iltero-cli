"""The files given beside a package, as one record asks for them.

The contract asks for each file by its store key (``<run id>/<hex digest>/<path>``) and compares what it gets with
what the record names. This module answers from the given folder. When a file it hands over is the file the record
names, it also writes a copy at the path the record cites it by, inside the run's folder of the scratch folder. The
record's other checks read the record's files by path from there, so they find the given files as they find the
package's own.

A file that is not the file the record names is never copied. A copy that has no place, such as one at a path another
file already holds, is a problem of that record only. A disk that fails is not: it stops the command.
"""

from __future__ import annotations

import errno
import hashlib
import os
import shutil
import stat
from collections.abc import Collection, Iterator, Mapping
from pathlib import Path
from typing import Final

from iltero_schemas.audit_package import RUNS_FOLDER, cited_file_store_key
from iltero_schemas.canonical.common.encoding import DIGEST_PREFIX
from iltero_schemas.models.common.car import CAR

from iltero.assurance.car.audit_package.given_folder import GivenFolder
from iltero.assurance.car.audit_package.read import PACKAGE_COMPONENT
from iltero.assurance.car.audit_package.scratch_paths import hidden
from iltero.assurance.car.record_package import MAX_TOTAL_BYTES
from iltero.core.archive import write_listed_file
from iltero.core.exceptions import EvaluatorError, IntegrityError, RecordNotSavedError, UsageError
from iltero.core.fs import sha256_of

# A file takes whole blocks of the disk, so a copy is counted, and checked against the free space, in blocks of this
# many bytes, and at least one.
BLOCK_BYTES: Final = 4096
# The errors of the disk itself. Any other error while a copy is placed belongs to the record the copy is for.
_DISK_ERRORS: Final = frozenset(
    code for code in (errno.ENOSPC, getattr(errno, "EDQUOT", None), errno.EIO, errno.EROFS) if code is not None
)


class GivenCopyNotPlacedError(IntegrityError):
    """A given file has no place at the path a record cites it by. It is a problem of that record only."""


def _blocks(size: int) -> int:
    """``size`` bytes rounded up to whole blocks, and at least one block."""
    return max(1, -(-size // BLOCK_BYTES)) * BLOCK_BYTES


def _holds_the_same_bytes(target: Path, data: bytes) -> bool:
    """Whether ``target`` is a regular file, not a link, whose bytes are ``data``."""
    try:
        status = os.lstat(target)
        return (
            stat.S_ISREG(status.st_mode)
            and status.st_size == len(data)
            and sha256_of(target) == hashlib.sha256(data).hexdigest()
        )
    except OSError:
        return False


def _is_disk_error(error: BaseException | None) -> bool:
    return isinstance(error, OSError) and error.errno in _DISK_ERRORS


class GivenForRecord(Mapping[str, bytes]):
    """The files of the given folder that ``car`` cites and the package does not hold, by store key."""

    def __init__(
        self,
        folder: GivenFolder,
        car: CAR,
        *,
        run_id: str,
        listed: Collection[str],
        scratch: Path,
    ) -> None:
        self._folder = folder
        self._run_id = run_id
        self._scratch = scratch
        # For each key, the digest, path and size the record names for each cited file the package does not hold.
        self._wanted: dict[str, tuple[str, str, int]] = {}
        for ref in car.evidence_refs:
            if f"{RUNS_FOLDER}/{run_id}/{ref.path}" not in listed:
                key = cited_file_store_key(run_id, ref.digest, ref.path)
                self._wanted[key] = (ref.digest, ref.path, ref.size_bytes)

    def __getitem__(self, key: str) -> bytes:
        wanted = self._wanted.get(key)
        if wanted is None:
            # The contract asks only for the keys of files the package does not hold, which are all here. Only a
            # miss in the given folder is a ``KeyError``.
            raise EvaluatorError("a file was asked for that the record does not cite")
        named_digest, path, size = wanted
        # One byte more than the size the record names shows a file that is larger.
        data = self._folder.read(key, min(size, MAX_TOTAL_BYTES) + 1)
        if f"{DIGEST_PREFIX}{hashlib.sha256(data).hexdigest()}" == named_digest and size == len(data):
            self._copy(path, data)
        return data

    def __iter__(self) -> Iterator[str]:
        return iter(self._wanted)

    def __len__(self) -> int:
        return len(self._wanted)

    def _copy(self, path: str, data: bytes) -> None:
        """Write ``data`` at ``path`` in the run's folder, never over a file that is already there. A file already there
        with the same bytes, which another unit folder's record put there, is the copy that is wanted."""
        target = self._scratch / RUNS_FOLDER / self._run_id / path
        if _holds_the_same_bytes(target, data):
            return
        needed = _blocks(len(data))
        try:
            free = shutil.disk_usage(self._scratch).free
        except OSError as exc:
            raise RecordNotSavedError(
                f"The CLI cannot read the free space of the scratch folder: {exc.strerror}."
            ) from exc
        if needed > free:
            raise RecordNotSavedError(
                f"The scratch folder has {free} bytes free, and a file given beside the package requires {needed}. "
                "Use --scratch-dir to name a folder that has room."
            )
        self._folder.charge_copy(needed)
        try:
            write_listed_file(
                self._scratch,
                f"{RUNS_FOLDER}/{self._run_id}/{path}",
                [data],
                size=len(data),
                component=PACKAGE_COMPONENT,
            )
        except (IntegrityError, UsageError, RecordNotSavedError) as exc:
            if _is_disk_error(exc.__cause__):
                raise RecordNotSavedError(hidden(exc.message, self._scratch)) from None
            # Another file of the package holds this path or one of its folders, or the path cannot be made.
            raise GivenCopyNotPlacedError(
                f"The CLI cannot place a file given beside the package at the path the record cites it by: {path}."
            ) from None
        except OSError as exc:
            if _is_disk_error(exc):
                raise RecordNotSavedError(
                    f"The CLI cannot write a file given beside the package: {exc.strerror}."
                ) from None
            raise GivenCopyNotPlacedError(
                f"The CLI cannot place a file given beside the package at the path the record cites it by: {path}."
            ) from None
