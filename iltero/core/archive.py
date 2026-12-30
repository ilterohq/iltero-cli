"""Safe extraction of an archive whose digest is known: every member of a gzip-compressed tar archive, or one named
program out of a gzip-compressed tar or a zip archive.

The archive's digest is checked here, over the same open file that is then
extracted, so the name is a promise: nothing is written unless the bytes are
the expected ones. A matching digest proves the archive is the one that was
expected, not that its contents are safe, so every member is checked before
a byte of it is written:

* the decompressed stream itself is capped, so an oversized header (a long
  name, an extended header) cannot exhaust memory before any member is seen;
* one leading ``/`` is removed, as tar does and as Open Policy Agent bundles
  are written; anything still absolute, ``..``, NUL, backslashes, a drive
  prefix, and names outside a conservative character set are refused;
* only regular files and directories are accepted — links of any kind,
  devices, pipes and sparse members are refused;
* two names that would be one file on a case-insensitive or Unicode-folding
  filesystem are refused, as are Windows reserved device names;
* sizes are capped while writing, files are created exclusively (``O_EXCL``)
  and directories through the same per-level checks as the scratch directory.

A violation is an integrity failure: the artifact that verified is not fit to
use, and fetching it again returns the same bytes.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import os
import re
import stat
import tarfile
import unicodedata
import zipfile
import zlib
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import IO, BinaryIO, Literal

from iltero.core.exceptions import IlteroError, IntegrityError, RecordNotSavedError
from iltero.core.fs import open_ro, secure_mkdir
from iltero.core.validation import WINDOWS_RESERVED_NAMES

_CHUNK = 64 * 1024
_FILE_MODE = 0o600
# A program taken out of an archive: only its owner may read or run it.
_PROGRAM_MODE = 0o700
# The archive formats a program may come in.
ArchiveFormat = Literal["tar.gz", "zip"]
# Header bytes tar may legitimately read per member beyond file content.
_HEADER_ALLOWANCE_PER_MEMBER = 4 * 1024
_MAX_COMPONENT = 255
_MAX_NAME = 1024
_COMPONENT = re.compile(r"[A-Za-z0-9._-]{1,255}")


@dataclass(frozen=True)
class ExtractionCaps:
    """Limits an archive may not exceed, enforced while writing."""

    max_files: int
    max_total_bytes: int
    max_member_bytes: int


class _CappedStream(io.RawIOBase):
    """Forward-only reader that refuses to yield more than ``limit`` bytes."""

    def __init__(self, inner: gzip.GzipFile, limit: int) -> None:
        self._inner = inner
        self._remaining = limit

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: bytearray | memoryview) -> int:  # type: ignore[override]
        chunk = self._inner.read(len(buffer))
        if len(chunk) > self._remaining:
            raise IntegrityError("The archive unpacks to more than the CLI allows.")
        self._remaining -= len(chunk)
        buffer[: len(chunk)] = chunk
        return len(chunk)


def _describe(name: str) -> str:
    return repr(name[:80])


def _safe_relative_name(
    name: str, *, component: re.Pattern[str] = _COMPONENT, strip_leading_slash: bool = True
) -> PurePosixPath:
    """Return ``name`` as a relative path inside the destination, or refuse it.

    Each part of the name must match ``component``. One leading ``/`` is removed unless ``strip_leading_slash`` is
    false, when it is refused.
    """
    if not name or "\x00" in name or "\\" in name or len(name) > _MAX_NAME:
        raise IntegrityError(f"The archive holds an entry with an invalid name: {_describe(name)}.")
    stripped = name[1:] if strip_leading_slash and name.startswith("/") else name
    rel = PurePosixPath(stripped)
    if rel.is_absolute() or os.path.isabs(stripped) or ".." in rel.parts:
        raise IntegrityError(f"The archive holds an entry that would be written outside its folder: {_describe(name)}.")
    for part in rel.parts:
        if not component.fullmatch(part) or part.endswith(".") or part.split(".")[0].lower() in WINDOWS_RESERVED_NAMES:
            raise IntegrityError(f"The archive holds a name that does not work on every system: {_describe(name)}.")
    return rel


def digest_of_open_file(handle: BinaryIO) -> str:
    """The SHA-256 digest of an open file, read from its start, which it is then rewound to."""
    sha = hashlib.sha256()
    while chunk := handle.read(_CHUNK):
        sha.update(chunk)
    handle.seek(0)
    return sha.hexdigest()


@contextmanager
def _verified_tar(archive: Path, expected_sha256: str, limit: int) -> Iterator[tarfile.TarFile]:
    """Open ``archive`` (``.tar.gz``) as a forward-only tar stream after checking its digest.

    The digest is taken over the same open file the stream is then read from. The decompressed stream is capped at
    ``limit`` bytes. Any damage in the archive is an integrity failure.
    """
    try:
        with open_ro(archive) as raw:
            actual = digest_of_open_file(raw)
            if actual != expected_sha256.lower():
                raise IntegrityError(
                    f"The archive does not have the expected digest sha256:{expected_sha256}. It has sha256:{actual}."
                )
            capped = io.BufferedReader(_CappedStream(gzip.GzipFile(fileobj=raw, mode="rb"), limit))
            with tarfile.open(fileobj=capped, mode="r|") as tar:
                yield tar
    except IlteroError:
        raise
    except (tarfile.TarError, EOFError, OSError, RecursionError, ValueError, UnicodeError) as exc:
        raise IntegrityError(f"The CLI cannot read the archive: {exc}.") from exc


def extract_verified(archive: Path, dest: Path, *, expected_sha256: str, caps: ExtractionCaps) -> list[Path]:
    """Extract ``archive`` (``.tar.gz``) into ``dest`` after checking its digest.

    ``dest`` must already exist and be private. Returns the regular files
    written, in archive order. Any violation raises :class:`IntegrityError`
    and leaves whatever was already written in place — the caller owns
    ``dest`` and discards it. An I/O failure while writing is reported as
    evidence not persisted.
    """
    limit = caps.max_total_bytes + _HEADER_ALLOWANCE_PER_MEMBER * caps.max_files
    with _verified_tar(archive, expected_sha256, limit) as tar:
        return _extract_members(tar, dest, caps)


def read_member(archive: Path, *, expected_sha256: str, name: str, max_bytes: int, max_members: int) -> bytes:
    """Return the bytes of the one file ``name`` in ``archive`` (``.tar.gz``), after checking the archive's digest.

    Nothing is written to disk. The file may be stored as ``name`` or as ``/name``, the way ``opa build`` writes it.
    It must appear once in all, be a regular file and hold at most ``max_bytes`` bytes. The archive may hold at most
    ``max_members`` members and unpack to at most ``max_bytes`` bytes of content. Anything else, including a missing
    file, is an integrity failure.
    """
    rel = _safe_relative_name(name, strip_leading_slash=False)
    if "/" in name or str(rel) != name:
        raise IntegrityError(f"The CLI takes a file from an archive only by a plain file name, not {_describe(name)}.")
    found: bytes | None = None
    limit = max_bytes + _HEADER_ALLOWANCE_PER_MEMBER * max_members
    with _verified_tar(archive, expected_sha256, limit) as tar:
        for index, entry in enumerate(tar):
            if index >= max_members:
                raise IntegrityError(f"The archive has more than {max_members} entries.")
            if entry.name not in (name, f"/{name}"):
                continue
            if found is not None:
                raise IntegrityError(f"The archive holds {_describe(name)} more than once.")
            if not entry.isreg() or entry.issparse() or entry.size > max_bytes:
                raise IntegrityError(f"The archive entry {name!r} is not a regular file of at most {max_bytes} bytes.")
            source = tar.extractfile(entry)
            if source is None:
                raise IntegrityError(f"The archive entry {_describe(name)} has no data.")
            with source:
                found = source.read(max_bytes + 1)
            if len(found) > max_bytes:
                raise IntegrityError(f"The archive entry {_describe(name)} is larger than {max_bytes} bytes.")
    if found is None:
        raise IntegrityError(f"The archive does not hold {_describe(name)}.")
    return found


def folded_name(rel: PurePosixPath) -> str:
    """``rel`` as one file is named on a case-insensitive or Unicode-folding filesystem."""
    return unicodedata.normalize("NFC", str(rel)).lower()


def _mkdir(target: Path, dest: Path) -> None:
    try:
        secure_mkdir(target, base=dest)
    except IlteroError as exc:
        raise IntegrityError(f"The CLI cannot create a folder for the archive. {exc.message}") from exc


def _extract_members(tar: tarfile.TarFile, dest: Path, caps: ExtractionCaps) -> list[Path]:
    written: list[Path] = []
    seen: set[str] = set()
    total = 0
    for index, member in enumerate(tar):
        if index >= caps.max_files:
            raise IntegrityError(f"The archive has more than {caps.max_files} entries.")
        rel = _safe_relative_name(member.name)
        if not rel.parts:
            if member.isdir():
                continue
            raise IntegrityError(f"The archive entry {_describe(member.name)} is not a regular file or folder.")
        folded = folded_name(rel)
        if folded in seen:
            raise IntegrityError(f"The archive holds two names that clash on some systems: {_describe(member.name)}.")
        seen.add(folded)
        target = dest / rel
        if member.isdir():
            _mkdir(target, dest)
            continue
        if not member.isreg() or member.issparse() or member.type == tarfile.GNUTYPE_SPARSE:
            raise IntegrityError(f"The archive entry {_describe(member.name)} is not a regular file or folder.")
        if member.size > caps.max_member_bytes:
            raise IntegrityError(
                f"The archive entry {_describe(member.name)} is larger than {caps.max_member_bytes} bytes."
            )
        if len(rel.parts) > 1:
            _mkdir(target.parent, dest)
        total = _write_member(tar, member, target, total, caps)
        written.append(target)
    return written


def write_new_file(target: Path, chunks: Iterable[bytes], *, max_bytes: int, what: str) -> int:
    """Create ``target`` exclusively, private to its owner, and write ``chunks`` to it. Return the bytes written.

    A file already there is never written over. More than ``max_bytes`` is an integrity failure. A failure to create
    or write the file is reported as evidence not persisted. ``what`` names the file in a message.
    """
    try:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), _FILE_MODE)
    except FileExistsError as exc:
        raise IntegrityError(f"A file already exists where the archive entry {what} belongs.") from exc
    except OSError as exc:
        raise RecordNotSavedError(f"The CLI cannot create {target.name}: {exc.strerror}.") from exc
    written = 0
    with os.fdopen(fd, "wb") as out:
        for chunk in chunks:
            written += len(chunk)
            if written > max_bytes:
                raise IntegrityError(f"The archive unpacks to more than the size limit, at {what}.")
            try:
                out.write(chunk)
            except OSError as exc:
                raise RecordNotSavedError(f"The CLI cannot write {target.name}: {exc.strerror}.") from exc
    return written


def write_listed_file(dest: Path, name: str, chunks: Iterable[bytes], *, size: int, component: re.Pattern[str]) -> Path:
    """Write the file listed as ``name`` under ``dest`` from ``chunks``, which hold at most ``size`` bytes.

    The name is relative, with no leading ``/``, and each of its parts matches ``component``. Folders are made one
    level at a time. A file already there is never written over. A name that is refused is an integrity failure. A
    folder that cannot be made is refused as a usage error, or reported as evidence not persisted when the disk fails.
    """
    rel = _safe_relative_name(name, component=component, strip_leading_slash=False)
    target = dest / rel
    if len(rel.parts) > 1:
        secure_mkdir(target.parent, base=dest)
    write_new_file(target, chunks, max_bytes=size, what=_describe(name))
    return target


def _write_member(tar: tarfile.TarFile, member: tarfile.TarInfo, target: Path, total: int, caps: ExtractionCaps) -> int:
    """Stream one member to ``target``; return the new running total."""
    source = tar.extractfile(member)
    if source is None:
        raise IntegrityError(f"The archive entry {_describe(member.name)} has no data.")
    limit = min(caps.max_member_bytes, caps.max_total_bytes - total)
    with source:
        return total + write_new_file(
            target, iter(lambda: source.read(_CHUNK), b""), max_bytes=limit, what=_describe(member.name)
        )


def extract_program(
    archive: Path, dest: Path, *, archive_format: ArchiveFormat, expected_sha256: str, member: str, max_bytes: int
) -> Path:
    """Write the one regular file named ``member`` from ``archive`` to ``dest``, only its owner able to run it.

    The archive's digest is checked first, over the same open file. Every other member is skipped. The member must
    appear exactly once under exactly that name, be a regular file (never a link), and hold at most ``max_bytes``.
    ``dest`` must not exist yet. Any violation raises :class:`IntegrityError` and leaves nothing at ``dest``.
    """
    if member.startswith("/") or str(_safe_relative_name(member)) != member:
        raise IntegrityError(
            f"The CLI takes a program from an archive only by its exact relative name, not {_describe(member)}."
        )
    # A file already at ``dest`` is never written over, and never removed: it is not this call's.
    existed = os.path.lexists(dest)
    try:
        with open_ro(archive) as raw:
            actual = digest_of_open_file(raw)
            if actual != expected_sha256.lower():
                raise IntegrityError(
                    f"The archive does not have the expected digest sha256:{expected_sha256}. It has sha256:{actual}."
                )
            if archive_format == "zip":
                _copy_zip_member(raw, member, dest, max_bytes)
            else:
                _copy_tar_member(raw, member, dest, max_bytes)
    except BaseException as exc:
        # A refused or damaged archive may have stopped halfway through the program, or after it: nothing is kept.
        if not existed:
            dest.unlink(missing_ok=True)
        if isinstance(exc, IlteroError) or not isinstance(exc, _UNREADABLE):
            raise
        raise IntegrityError(f"The CLI cannot read the archive: {exc}.") from exc
    return dest


# The errors a damaged archive raises while it is read.
_UNREADABLE = (
    tarfile.TarError,
    zipfile.BadZipFile,
    zlib.error,
    EOFError,
    OSError,
    RecursionError,
    ValueError,
    UnicodeError,
    NotImplementedError,
    RuntimeError,
)
# The most members an archive that holds a program may have, and the header bytes each may add when it is read.
_MAX_PROGRAM_ARCHIVE_MEMBERS = 256
# The zip flag that marks an encrypted entry.
_ZIP_FLAG_ENCRYPTED = 0x1


def _copy_tar_member(raw: BinaryIO, name: str, dest: Path, max_bytes: int) -> None:
    """Read the archive as one capped stream, write the program when it comes, and refuse a second copy."""
    limit = max_bytes * 2 + _HEADER_ALLOWANCE_PER_MEMBER * _MAX_PROGRAM_ARCHIVE_MEMBERS
    found = False
    capped = io.BufferedReader(_CappedStream(gzip.GzipFile(fileobj=raw, mode="rb"), limit))
    with tarfile.open(fileobj=capped, mode="r|") as tar:
        for index, entry in enumerate(tar):
            if index >= _MAX_PROGRAM_ARCHIVE_MEMBERS:
                raise IntegrityError(f"The archive has more than {_MAX_PROGRAM_ARCHIVE_MEMBERS} entries.")
            if entry.name != name:
                continue
            if found:
                raise IntegrityError(f"The archive holds {_describe(name)} more than once.")
            if not entry.isreg() or entry.issparse() or entry.size > max_bytes:
                raise IntegrityError(f"The archive entry {name!r} is not a regular file of at most {max_bytes} bytes.")
            source = tar.extractfile(entry)
            if source is None:
                raise IntegrityError(f"The archive entry {_describe(name)} has no data.")
            with source:
                _write_program(source, dest, max_bytes, name)
            found = True
    if not found:
        raise IntegrityError(f"The archive does not hold {_describe(name)}.")


def _copy_zip_member(raw: BinaryIO, name: str, dest: Path, max_bytes: int) -> None:
    with zipfile.ZipFile(raw) as archive:
        entries = [entry for entry in archive.infolist() if entry.filename == name]
        if len(entries) != 1:
            raise IntegrityError(f"The archive holds {_describe(name)} {len(entries)} times. It must hold it once.")
        (entry,) = entries
        kind = stat.S_IFMT(entry.external_attr >> 16)
        if kind not in (0, stat.S_IFREG) or entry.flag_bits & _ZIP_FLAG_ENCRYPTED or entry.file_size > max_bytes:
            raise IntegrityError(f"The archive entry {name!r} is not a plain file of at most {max_bytes} bytes.")
        with archive.open(entry) as source:
            _write_program(source, dest, max_bytes, name)


def _write_program(source: IO[bytes], dest: Path, max_bytes: int, name: str) -> None:
    """Stream ``source`` to the new file ``dest``, refusing more than ``max_bytes``."""
    try:
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), _PROGRAM_MODE)
    except OSError as exc:
        raise RecordNotSavedError(f"The CLI cannot create {dest.name}: {exc.strerror}.") from exc
    written = 0
    with os.fdopen(fd, "wb") as out:
        while chunk := source.read(_CHUNK):
            written += len(chunk)
            if written > max_bytes:
                raise IntegrityError(f"The archive entry {_describe(name)} is larger than {max_bytes} bytes.")
            try:
                out.write(chunk)
            except OSError as exc:
                raise RecordNotSavedError(f"The CLI cannot write {dest.name}: {exc.strerror}.") from exc
