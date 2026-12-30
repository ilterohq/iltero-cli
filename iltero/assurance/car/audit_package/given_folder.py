"""The folder of cited files a reader gives beside an audit package.

The folder is laid out as the run's storage keeps its files: ``<run id>/<sha256 hex>/<path>``. The run id names
a folder, and so does the 64 lowercase hex digits of the file's sha256 digest. The path is the one a record cites the
file by, or ``car.json`` for a record, and it may hold folders. This module lists the folder once, refuses a folder it
cannot trust, and later hands out the bytes of one file when asked for it.

The CLI never follows a link and never reads a name that is not in that layout. A name is compared exactly as it is
listed, never through the file system's own matching, so a file under the right digest but at another path is not the
file asked for. A file that is in the folder and has another name is only reported as not used.
"""

from __future__ import annotations

import os
import re
import stat
import sys
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from iltero_schemas.audit_package import MAX_GIVEN_FILES, MAX_GIVEN_FILES_BYTES, MAX_OTHER_RECORD_BYTES
from iltero_schemas.models.common.fields import MAX_PATH_COMPONENTS, UUID_PATTERN

from iltero.core.exceptions import InvalidInputError, UsageError
from iltero.core.fs import is_link
from iltero.core.long_paths import long_path

# The run folders of a store are named by run id. The pattern holds its own anchors.
_RUN_FOLDER: Final = re.compile(UUID_PATTERN)
# The digest folder of a store is named by the 64 lowercase hex digits of the file's sha256 digest.
_DIGEST_FOLDER: Final = re.compile(r"[0-9a-f]{64}")
# The most folders deep a listed file may be: the run folder, the digest folder and the folders of the longest path.
_MOST_DEPTH: Final = 2 + MAX_PATH_COMPONENTS
# The most folders a given folder may hold. The contract limits files only. Each file may lie in its own digest folder
# and its own folders for the path, and each run has a folder. The bound is deliberately looser than that count.
MOST_GIVEN_FOLDERS: Final = MAX_GIVEN_FILES * (1 + MAX_PATH_COMPONENTS) + MAX_GIVEN_FILES
# A file is opened without following a link and without waiting for a pipe to be written to.
_FILE_FLAGS: Final = (
    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
)


class GivenFilesRefusedError(InvalidInputError):
    """The folder of cited files is not one the CLI accepts, or a file in it cannot be trusted. Exit code 5."""


@dataclass(frozen=True)
class _Entry:
    """A regular file the listing found: where it is, how big it was, which file it was and the folders above it, from
    the given folder down, each with the identity it had when it was listed."""

    path: Path
    size: int
    identity: tuple[int, int]
    folders: tuple[tuple[Path, tuple[int, int]], ...]


def _refuse(path: Path, why: str) -> GivenFilesRefusedError:
    return GivenFilesRefusedError(f"The CLI refused the folder of cited files: {path} {why}.")


def refuse_overlap(folder: Path, scratch: Path) -> None:
    """Refuse a folder of cited files that holds the scratch folder or is held by it. The CLI writes to the scratch
    folder and removes it, so neither may contain the other."""
    given = folder.resolve(strict=False)
    private = scratch.resolve(strict=False)
    if given.is_relative_to(private) or private.is_relative_to(given):
        raise UsageError(
            f"The --cited-files folder {given} and the scratch folder {private} overlap. "
            "Choose folders that do not overlap."
        )


def _reach(path: Path) -> Path:
    """``path`` as the operating system is given it, so a long path is reached. Messages name ``path`` itself."""
    return long_path(path, platform=sys.platform)


def _identity(st: os.stat_result) -> tuple[int, int]:
    return (st.st_dev, st.st_ino)


@dataclass(frozen=True)
class _Child:
    name: str
    path: Path
    st: os.stat_result


class _Listing:
    """The entries seen while one folder is listed, with the checks of how many files and how many folders there may
    be."""

    def __init__(self, folder: Path) -> None:
        self._folder = folder
        self._files = 0
        self._folders = 0

    def children(self, folder: Path) -> list[_Child]:
        """The entries of ``folder``, each with what it is as the listing sees it, without following links."""
        found = []
        try:
            with os.scandir(_reach(folder)) as entries:
                for entry in entries:
                    # The listing's own stat gives no file identity on Windows, so each entry is stat-ed on its own.
                    child = _Child(entry.name, folder / entry.name, os.lstat(_reach(folder / entry.name)))
                    self._count(child)
                    found.append(child)
        except OSError as exc:
            raise _refuse(folder, f"cannot be listed: {exc.strerror}") from exc
        return found

    def _count(self, child: _Child) -> None:
        if stat.S_ISDIR(child.st.st_mode):
            self._folders += 1
            if self._folders > MOST_GIVEN_FOLDERS:
                raise _refuse(self._folder, "holds more folders than the CLI's folder limit allows")
        else:
            self._files += 1
            if self._files > MAX_GIVEN_FILES:
                raise _refuse(self._folder, "holds more files than the CLI accepts")


class GivenFolder:
    """The files given beside a package, listed once and read only by the exact name of a store key."""

    def __init__(self, folder: Path, names: tuple[str, ...], readable: dict[str, _Entry]) -> None:
        self.folder = folder
        # Every regular file in the folder, as its path below the folder written with ``/``, sorted.
        self.names = names
        self._readable = readable
        self._keys_read: set[str] = set()
        self._bytes_read = 0
        self._bytes_copied = 0

    @property
    def keys_read(self) -> frozenset[str]:
        """The keys of the files that were read to be compared with a record."""
        return frozenset(self._keys_read)

    @classmethod
    def open(cls, folder: Path) -> GivenFolder:
        """List ``folder`` and everything in it, and follow nothing.

        The CLI refuses the folder when it is a link, when anything in it is a link or neither a file nor a folder,
        when a folder is deeper than a record's longest cited path allows, or when it holds more files than the
        contract allows or more folders than the CLI's own folder limit.
        """
        try:
            st = os.lstat(_reach(folder))
        except OSError as exc:
            raise _refuse(folder, f"cannot be read: {exc.strerror}") from exc
        if is_link(st) or not stat.S_ISDIR(st.st_mode):
            raise _refuse(folder, "is a link or is not a folder")
        names: list[str] = []
        readable: dict[str, _Entry] = {}
        listing = _Listing(folder)
        cls._list(listing, folder, (), ((folder, _identity(st)),), names, readable)
        return cls(folder, tuple(sorted(names)), readable)

    @classmethod
    def _list(
        cls,
        listing: _Listing,
        folder: Path,
        above: tuple[str, ...],
        folders: tuple[tuple[Path, tuple[int, int]], ...],
        names: list[str],
        readable: dict[str, _Entry],
    ) -> None:
        """Add the entries of ``folder``, which is ``above`` names below the given folder, to ``names``, and the files
        that lie at ``<run id>/<digest folder>/<path>`` to ``readable``."""
        for child in listing.children(folder):
            below = (*above, child.name)
            if stat.S_ISREG(child.st.st_mode) and not is_link(child.st):
                key = "/".join(below)
                names.append(key)
                if len(below) > 2 and _RUN_FOLDER.fullmatch(below[0]) and _DIGEST_FOLDER.fullmatch(below[1]):
                    readable[key] = _Entry(child.path, child.st.st_size, _identity(child.st), folders)
            elif stat.S_ISDIR(child.st.st_mode) and not is_link(child.st):
                if len(below) >= _MOST_DEPTH:
                    raise _refuse(child.path, "is nested deeper than any path a record can cite")
                cls._list(listing, child.path, below, (*folders, (child.path, _identity(child.st))), names, readable)
            else:
                raise _refuse(child.path, "is a link, or is neither a file nor a folder")

    @property
    def keys(self) -> tuple[str, ...]:
        """The keys of the files the folder holds as a store does: ``<run id>/<hex digest>/<path>``, sorted."""
        return tuple(sorted(self._readable))

    def holds(self, key: str) -> bool:
        """Whether the folder holds a file at ``key``, which is ``<run id>/<hex digest>/<path>``."""
        return key in self._readable

    def read(self, key: str, most: int) -> bytes:
        """The file at ``key``, which is ``<run id>/<hex digest>/<path>``, read to at most ``most`` bytes.

        A ``KeyError`` says the folder holds no such file. A file that is no longer the file the listing found is
        refused, never taken as not given. Every read is charged to the total, also of a file read before.
        """
        entry = self._readable[key]
        data = _read_entry(entry, most)
        self._keys_read.add(key)
        self._bytes_read += len(data)
        if self._bytes_read > MAX_GIVEN_FILES_BYTES:
            raise GivenFilesRefusedError(
                f"The files that the records require from {self.folder} come to more bytes than the CLI accepts "
                "for one package. A file counts each time the CLI reads it."
            )
        return data

    def charge_copy(self, size: int) -> None:
        """Count ``size`` bytes copied into the scratch folder, and refuse more than a package can be given."""
        self._bytes_copied += size
        if self._bytes_copied > MAX_GIVEN_FILES_BYTES:
            raise GivenFilesRefusedError(
                f"The copies of the files that the records require from {self.folder} come to more bytes than the CLI "
                "accepts for one package."
            )


class GivenRecordFiles(Mapping[str, bytes]):
    """The files of a folder, as the contract looks for the other accepted records of a unit.

    A file is opened only when its key is asked for. A key the folder does not hold raises ``KeyError``, which the
    contract takes as a record that was not given. A file is read to at most one byte more than the contract accepts as
    a record, so a larger file is seen as too large and never read whole.
    """

    def __init__(self, folder: GivenFolder | None) -> None:
        self._folder = folder

    def __getitem__(self, key: str) -> bytes:
        if self._folder is None or not self._folder.holds(key):
            raise KeyError(key)
        return self._folder.read(key, MAX_OTHER_RECORD_BYTES + 1)

    def __contains__(self, key: object) -> bool:
        """Whether the folder holds a file at ``key``. No file is read."""
        return isinstance(key, str) and self._folder is not None and self._folder.holds(key)

    def __iter__(self) -> Iterator[str]:
        return iter(() if self._folder is None else self._folder.keys)

    def __len__(self) -> int:
        return 0 if self._folder is None else len(self._folder.keys)


def _read_entry(entry: _Entry, most: int) -> bytes:
    """Check the file is still the regular file the listing found, open it, check again, and read at most ``most``
    bytes of it, and never more than its size and one byte."""
    try:
        for above, identity in entry.folders:
            seen = os.lstat(_reach(above))
            if is_link(seen) or not stat.S_ISDIR(seen.st_mode) or _identity(seen) != identity:
                raise _refuse(above, "is no longer the folder the CLI listed")
        before = os.lstat(_reach(entry.path))
        found = (_identity(before), before.st_size)
        if is_link(before) or not stat.S_ISREG(before.st_mode) or found != (entry.identity, entry.size):
            raise _refuse(entry.path, "is no longer the file the CLI listed")
        fd = os.open(_reach(entry.path), _FILE_FLAGS)
    except OSError as exc:
        raise _refuse(entry.path, f"cannot be opened: {exc.strerror}") from exc
    with os.fdopen(fd, "rb") as handle:
        st = os.fstat(handle.fileno())
        if not stat.S_ISREG(st.st_mode) or _identity(st) != entry.identity or st.st_size != entry.size:
            raise _refuse(entry.path, "is no longer the file the CLI listed")
        try:
            return handle.read(min(most, entry.size + 1))
        except OSError as exc:
            raise _refuse(entry.path, f"cannot be read: {exc.strerror}") from exc
