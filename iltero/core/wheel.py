"""Unpacking a Python wheel whose digest is known, and checking an unpacked folder against what its wheels hold.

A wheel is a zip archive of a package's files with a file list, ``RECORD``, that names each file with its digest and
size. A pinned scanner written in Python runs from its wheels unpacked into one folder that this Python interpreter
adds to its import path. No installer runs and no code runs while the wheels are unpacked.

The wheel's own digest is checked first, over the same open file. Then every member is checked before a byte of it is
written:

* its name is a relative path inside the folder, written the one way such a path is written: no absolute path,
  ``..``, ``.``, empty part, backslash, NUL or ``:``, no part that ends in a dot or a space and no Windows device name,
  and no two names that are one file on a case-insensitive or Unicode-folding filesystem;
* it is a plain file: never a link, a device or an encrypted entry, and its size is capped;
* it is listed in ``RECORD`` with the same digest and size. ``RECORD`` itself is listed without a digest.

The console scripts under ``<name>.data/scripts/`` and the data files under ``<name>.data/data/``, which belong in the
Python installation's own folder, are not unpacked. Any other ``.data`` folder, such as one that holds code or C
headers, is refused, since its files would belong outside the folder.

What the folder must hold is worked out again from the wheels themselves, never kept in the folder: whoever can change
the folder could change such a list with it. :func:`wheel_files` gives every file a checked wheel puts in the folder,
and :func:`unpacked_problems` compares the folder with them before each run. It refuses a file no wheel holds (a
``*.pth`` file, ``sitecustomize.py`` or a ``__pycache__`` file would run code), a folder no file needs, a listed file
that is missing or changed, a link, and anything it cannot read. So a run must not write bytecode into the folder.
"""

from __future__ import annotations

import base64
import binascii
import csv
import hashlib
import io
import os
import stat
import zipfile
import zlib
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import IO

from iltero.core.archive import digest_of_open_file, folded_name
from iltero.core.exceptions import IlteroError, IntegrityError, RecordNotSavedError
from iltero.core.fs import is_link, open_ro, secure_mkdir, sha256_of, writable_by_another_user
from iltero.core.validation import WINDOWS_RESERVED_NAMES

# How much of a member is read at a time.
_READ_CHUNK_BYTES = 64 * 1024
# An unpacked file: only its owner may read or change it.
_FILE_MODE = 0o600
# The zip flag that marks an encrypted entry.
_ZIP_FLAG_ENCRYPTED = 0x1
# The longest name a member may have.
_MAX_NAME_LENGTH = 1024
# The length of a SHA-256 digest, in bytes.
_SHA256_BYTES = 32
# The errors a damaged wheel raises while it is read.
_UNREADABLE = (
    zipfile.BadZipFile,
    zlib.error,
    EOFError,
    OSError,
    ValueError,
    UnicodeError,
    NotImplementedError,
    RuntimeError,
)


@dataclass(frozen=True)
class WheelCaps:
    """Limits one wheel may not exceed, enforced while reading and writing."""

    max_members: int
    max_member_bytes: int
    max_total_bytes: int


@dataclass(frozen=True)
class UnpackedFile:
    """A file a wheel puts in the folder: its SHA-256 digest (hexadecimal) and size."""

    sha256: str
    size: int


def _relative(name: str) -> PurePosixPath:
    """``name`` as a relative path inside the folder, or a refusal."""
    if not name or "\x00" in name or "\\" in name or len(name) > _MAX_NAME_LENGTH:
        raise IntegrityError(f"The wheel holds a file with an invalid name: {name[:80]!r}.")
    path = PurePosixPath(name)
    if path.is_absolute() or os.path.isabs(name) or not path.parts or str(path) != name.removesuffix("/"):
        raise IntegrityError(
            f"The wheel holds a file name that leaves the folder or is not written plainly: {name[:80]!r}."
        )
    for part in path.parts:
        if part in ("..", ".") or ":" in part or part.endswith((".", " ")):
            raise IntegrityError(
                f"The wheel holds a file name that leaves the folder or is not written plainly: {name[:80]!r}."
            )
        if part.split(".")[0].lower() in WINDOWS_RESERVED_NAMES:
            raise IntegrityError(f"The wheel holds a file named after a Windows device: {name[:80]!r}.")
    return path


def _record_digest(value: str) -> str:
    """The hexadecimal SHA-256 digest a ``RECORD`` row gives as ``sha256=<urlsafe base64>``."""
    algorithm, _, encoded = value.partition("=")
    try:
        raw = base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise IntegrityError(f"The wheel's RECORD names a digest that is not SHA-256: {value[:80]!r}.") from exc
    if algorithm != "sha256" or len(raw) != _SHA256_BYTES:
        raise IntegrityError(f"The wheel's RECORD names a digest that is not SHA-256: {value[:80]!r}.")
    return raw.hex()


def _record(archive: zipfile.ZipFile, caps: WheelCaps) -> tuple[str, dict[str, UnpackedFile]]:
    """The wheel's own ``RECORD`` (the one in its top-level ``.dist-info`` folder), and every file it lists with a
    digest, by name. A ``RECORD`` of a package the wheel carries inside its own code is an ordinary file."""
    records = [
        entry
        for entry in archive.infolist()
        if len(PurePosixPath(entry.filename).parts) == 2 and entry.filename.endswith(".dist-info/RECORD")
    ]
    if len(records) != 1:
        raise IntegrityError("The wheel does not hold exactly one RECORD file in its top-level .dist-info folder.")
    (entry,) = records
    if entry.file_size > caps.max_member_bytes:
        raise IntegrityError(f"The wheel's RECORD is larger than {caps.max_member_bytes} bytes.")
    listed: dict[str, UnpackedFile] = {}
    for row in csv.reader(io.TextIOWrapper(archive.open(entry), encoding="utf-8")):
        if len(row) != 3:
            raise IntegrityError("The wheel's RECORD has a row that is not path, digest, size.")
        path, digest, size = row
        if path == entry.filename:
            continue
        if path in listed:
            raise IntegrityError(f"The wheel's RECORD lists {path[:80]!r} twice.")
        listed[path] = UnpackedFile(_record_digest(digest), int(size))
    return entry.filename, listed


# What happens to each member that goes in the folder: it is written, or, when the folder is only checked, measured.
_Member = Callable[[zipfile.ZipFile, zipfile.ZipInfo, PurePosixPath], UnpackedFile]


def unpack_wheel(wheel: Path, folder: Path, *, expected_sha256: str, caps: WheelCaps) -> dict[str, UnpackedFile]:
    """Unpack ``wheel`` into ``folder`` after checking its digest; return every file written, by its path in the folder.

    ``folder`` must already exist and be private. A file already there is never written over, so two wheels cannot
    give the same file. Any violation raises :class:`IntegrityError` and leaves what was written for the caller, who
    discards the folder.
    """

    def write(archive: zipfile.ZipFile, entry: zipfile.ZipInfo, path: PurePosixPath) -> UnpackedFile:
        if len(path.parts) > 1:
            try:
                secure_mkdir(folder.joinpath(*path.parts[:-1]), base=folder)
            except IlteroError as exc:
                raise IntegrityError(
                    f"The CLI cannot make a folder for {entry.filename[:80]!r}. {exc.message}"
                ) from exc
        with archive.open(entry) as source:
            return _write(source, folder.joinpath(*path.parts), caps.max_member_bytes, entry.filename)

    return _read_wheel(wheel, expected_sha256, caps, write)


def wheel_files(wheel: Path, *, expected_sha256: str, caps: WheelCaps) -> dict[str, UnpackedFile]:
    """Every file ``wheel`` puts in the folder, by its path there, after checking its digest. Nothing is written."""

    def measure(archive: zipfile.ZipFile, entry: zipfile.ZipInfo, path: PurePosixPath) -> UnpackedFile:
        with archive.open(entry) as source:
            return _measure(source, caps.max_member_bytes, entry.filename)

    return _read_wheel(wheel, expected_sha256, caps, measure)


def _read_wheel(wheel: Path, expected_sha256: str, caps: WheelCaps, member: _Member) -> dict[str, UnpackedFile]:
    try:
        with open_ro(wheel) as raw:
            actual = digest_of_open_file(raw)
            if actual != expected_sha256.lower():
                raise IntegrityError(
                    f"The wheel does not have the expected digest sha256:{expected_sha256}. It has sha256:{actual}."
                )
            with zipfile.ZipFile(raw) as archive:
                return _members(archive, caps, member)
    except IlteroError:
        raise
    except _UNREADABLE as exc:
        raise IntegrityError(f"The CLI cannot read the wheel: {exc}.") from exc


def _members(archive: zipfile.ZipFile, caps: WheelCaps, member: _Member) -> dict[str, UnpackedFile]:
    entries = archive.infolist()
    if len(entries) > caps.max_members:
        raise IntegrityError(f"The wheel holds more than {caps.max_members} entries.")
    record_name, listed = _record(archive, caps)
    data_folder = record_name.removesuffix(".dist-info/RECORD") + ".data/"
    # The parts of the ``.data`` folder that are not unpacked: console scripts, and data files for the installation.
    skipped = (data_folder + "scripts/", data_folder + "data/")
    files: dict[str, UnpackedFile] = {}
    seen: set[str] = set()
    total = 0
    for entry in entries:
        name = entry.filename
        path = _relative(name)
        folded = folded_name(path)
        if folded in seen:
            raise IntegrityError(f"The wheel holds two names that some file systems treat as one file: {name[:80]!r}.")
        seen.add(folded)
        if entry.is_dir() or name.startswith(skipped):
            continue
        if name.startswith(data_folder) or (len(path.parts) > 1 and path.parts[0].endswith(".data")):
            raise IntegrityError(f"The wheel holds files meant outside the folder: {name[:80]!r}.")
        kind = stat.S_IFMT(entry.external_attr >> 16)
        cap = caps.max_member_bytes
        if kind not in (0, stat.S_IFREG) or entry.flag_bits & _ZIP_FLAG_ENCRYPTED or entry.file_size > cap:
            raise IntegrityError(
                f"The wheel holds an entry that is not a plain file of at most {cap} bytes: {name[:80]!r}."
            )
        total += entry.file_size
        if total > caps.max_total_bytes:
            raise IntegrityError(f"The wheel unpacks to more than {caps.max_total_bytes} bytes.")
        got = member(archive, entry, path)
        if name != record_name:
            expected = listed.get(name)
            if expected is None:
                raise IntegrityError(f"The file {name[:80]!r} in the wheel is not listed in its RECORD.")
            if expected != got:
                raise IntegrityError(f"The file {name[:80]!r} in the wheel does not match its RECORD row.")
        files[name] = got
    unlisted = sorted(set(listed) - set(files) - {name for name in listed if name.startswith(skipped)})
    if unlisted:
        raise IntegrityError(f"The wheel's RECORD lists a file that the wheel does not hold: {unlisted[0][:80]!r}.")
    return files


def _write(source: IO[bytes], target: Path, cap: int, name: str) -> UnpackedFile:
    """Stream one member to the new file ``target``; return what was written."""
    try:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), _FILE_MODE)
    except FileExistsError as exc:
        raise IntegrityError(f"Two wheels give the same file: {name[:80]!r}.") from exc
    except OSError as exc:
        raise RecordNotSavedError(f"The CLI cannot create {target.name}: {exc.strerror}.") from exc
    sha = hashlib.sha256()
    size = 0
    try:
        with os.fdopen(fd, "wb") as out:
            while chunk := source.read(_READ_CHUNK_BYTES):
                size += len(chunk)
                if size > cap:
                    raise IntegrityError(f"The file {name[:80]!r} in the wheel is larger than {cap} bytes.")
                sha.update(chunk)
                out.write(chunk)
    except OSError as exc:
        raise RecordNotSavedError(f"The CLI cannot write {target.name}: {exc.strerror}.") from exc
    return UnpackedFile(sha.hexdigest(), size)


def _measure(source: IO[bytes], cap: int, name: str) -> UnpackedFile:
    sha = hashlib.sha256()
    size = 0
    while chunk := source.read(_READ_CHUNK_BYTES):
        size += len(chunk)
        if size > cap:
            raise IntegrityError(f"The file {name[:80]!r} in the wheel is larger than {cap} bytes.")
        sha.update(chunk)
    return UnpackedFile(sha.hexdigest(), size)


def merged_files(wheels: Iterable[Mapping[str, UnpackedFile]]) -> dict[str, UnpackedFile]:
    """Every file of several wheels unpacked into one folder, by its path there. Two wheels may not give one file."""
    merged: dict[str, UnpackedFile] = {}
    for files in wheels:
        for name, file in files.items():
            if name in merged:
                raise IntegrityError(f"Two wheels give the same file: {name[:80]!r}.")
            merged[name] = file
    return merged


def unpacked_problems(folder: Path, expected: Mapping[str, UnpackedFile]) -> list[str]:
    """Every way ``folder`` differs from ``expected``. Anything that cannot be read is a problem, never skipped."""
    try:
        top = os.lstat(folder)
    except OSError as exc:
        return [f"{folder} cannot be read: {exc.strerror}"]
    if is_link(top) or not stat.S_ISDIR(top.st_mode) or writable_by_another_user(top):
        return [f"{folder} is not a plain folder that only its owner can change"]
    needed = {parent.as_posix() for name in expected for parent in PurePosixPath(name).parents} - {"."}
    problems: list[str] = []
    seen: set[str] = set()

    def unreadable(error: OSError) -> None:
        where = Path(str(error.filename))
        shown = where.relative_to(folder).as_posix() if where.is_relative_to(folder) else where.name
        problems.append(f"{shown} cannot be read: {error.strerror}")

    for root, directories, files in os.walk(folder, followlinks=False, onerror=unreadable):
        here = Path(root)
        for name in [*directories, *files]:
            path = here / name
            relative = path.relative_to(folder).as_posix()
            problems.extend(_entry_problems(path, relative, expected, needed, seen))
    problems.extend(f"{name} is missing" for name in sorted(set(expected) - seen))
    return problems


def _entry_problems(
    path: Path, relative: str, expected: Mapping[str, UnpackedFile], needed: set[str], seen: set[str]
) -> list[str]:
    try:
        st = os.lstat(path)
    except OSError as exc:
        return [f"{relative} cannot be read: {exc.strerror}"]
    if is_link(st):
        return [f"{relative} is a link"]
    if writable_by_another_user(st):
        return [f"{relative} can be changed by another user"]
    if stat.S_ISDIR(st.st_mode):
        return [] if relative in needed else [f"{relative} is a folder no file of the wheels needs"]
    if not stat.S_ISREG(st.st_mode):
        return [f"{relative} is not a plain file or folder"]
    seen.add(relative)
    want = expected.get(relative)
    if want is None:
        return [f"{relative} is not a file the wheels hold"]
    try:
        got = UnpackedFile(sha256_of(path), st.st_size)
    except (OSError, IlteroError):
        return [f"{relative} cannot be read"]
    return [] if got == want else [f"{relative} has changed since it was unpacked"]
