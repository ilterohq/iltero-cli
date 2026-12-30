"""Fetching each wanted file, checking it, and writing only the bytes that match.

One file's failure never stops the others. Only the size limit does: once it is reached, the remaining files are not
looked at. A file is written only after its size and digest match.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Final

from iltero_schemas.audit_package import MAX_GIVEN_FILES_BYTES
from iltero_schemas.canonical import digest as digest_of_bytes

from iltero.assurance.car.storage_fetch.destination import Destination
from iltero.assurance.car.storage_fetch.expected import NEVER_SHOWN_STORED, READ_AS_A_RECORD
from iltero.assurance.car.storage_fetch.objects import (
    ObjectAbsentError,
    ObjectDeletedError,
    ObjectNotReadError,
    ObjectReader,
    StoredBytes,
)
from iltero.assurance.car.storage_fetch.wanted import WantedFile
from iltero.core.exceptions import RecordNotSavedError
from iltero.core.exit_codes import ExitCode, highest


class Outcome(StrEnum):
    """What became of one wanted file."""

    FETCHED = "fetched"
    MISSING = "missing"
    DIFFERS = "differs"
    TOO_LARGE = "too_large"
    NOT_READ = "not_read"
    NOT_WRITTEN = "not_written"
    LIMIT_REACHED = "limit_reached"


_EXIT_CODES = {
    Outcome.FETCHED: ExitCode.OK,
    Outcome.MISSING: ExitCode.COVERAGE_GAP,
    Outcome.DIFFERS: ExitCode.INTEGRITY_FAILED,
    Outcome.TOO_LARGE: ExitCode.INTEGRITY_FAILED,
    Outcome.NOT_READ: ExitCode.RECORD_NOT_SAVED,
    Outcome.NOT_WRITTEN: ExitCode.RECORD_NOT_SAVED,
    Outcome.LIMIT_REACHED: ExitCode.INVALID_INPUT,
}
NEVER_STORED_NOTE: Final = "nothing shows that this file was ever stored"
_OVER_CAP: Final = "the latest version is larger than the CLI reads for one file, so it was not compared"
_VERSION_OVER_CAP: Final = "a version is larger than the CLI reads for one file, so it was not compared"
_LIMIT: Final = "The files come to more than {limit}. Fetch one record at a time with --record."
_SIZE_ONLY: Final = "the bytes have the named digest, and their size is not the size the input names"


class Latest(StrEnum):
    """How the latest version of a file's key stands against the file."""

    DIFFERS = "differs"
    DELETED = "deleted"


@dataclass(frozen=True)
class VersionSeen:
    """A version that is not the file. Its digest and size are unknown when it was not read, or when it is
    ``over_cap``: larger than the most the file may hold."""

    version_id: str | None
    digest: str | None
    size: int | None
    over_cap: bool


@dataclass(frozen=True)
class FileResult:
    """What became of one wanted file.

    ``size`` and ``version_id`` describe the bytes that matched, whether or not they could be written. They are
    ``None`` when nothing matched. ``latest`` is ``differs`` when the latest version is known not to be the file,
    ``deleted`` when it is a deletion, and ``None`` otherwise. ``latest_version`` describes a latest version that was
    read and did not match. When it is larger than the CLI reads and may still be the file, it was not compared, so
    ``latest`` is ``None``. ``rejected_version`` describes one version that is not the file, when the latest version
    is a deletion and the outcome is ``differs``.
    """

    file: WantedFile
    outcome: Outcome
    size: int | None = None
    version_id: str | None = None
    latest: Latest | None = None
    latest_version: VersionSeen | None = None
    rejected_version: VersionSeen | None = None
    reason: str | None = None


def exit_code_of(results: Sequence[FileResult]) -> ExitCode:
    """The code of the whole fetch, by the precedence every command uses."""
    return highest([ExitCode.OK, *(_EXIT_CODES[result.outcome] for result in results)])


def _matches(file: WantedFile, content: bytes) -> bool:
    """Whether ``content`` is the file. When the input names two sizes for one digest, the digest alone settles it."""
    if len(content) > file.cap or digest_of_bytes(content) != file.digest:
        return False
    return len(file.sizes) != 1 or len(content) in file.sizes


def _seen(file: WantedFile, stored: StoredBytes) -> VersionSeen:
    if len(stored.content) > file.cap:
        return VersionSeen(stored.version_id, None, None, True)
    return VersionSeen(stored.version_id, digest_of_bytes(stored.content), len(stored.content), False)


def _reasons(file: WantedFile, seen: VersionSeen | None, incomplete: str) -> str | None:
    """The reason of a result that did not match: that only the size differs, and what was not looked at."""
    size_only = _SIZE_ONLY if seen is not None and seen.digest == file.digest else ""
    return "; ".join(each for each in (size_only, incomplete) if each) or None


@dataclass(frozen=True)
class _Found:
    result: FileResult
    content: bytes | None = None


def _fetched(
    file: WantedFile,
    stored: StoredBytes,
    latest: Latest | None = None,
    latest_version: VersionSeen | None = None,
) -> _Found:
    result = FileResult(file, Outcome.FETCHED, len(stored.content), stored.version_id, latest, latest_version)
    return _Found(result, stored.content)


def readable_size(count: int) -> str:
    """``count`` bytes in a unit a person reads, with the exact number of bytes."""
    exact = "1 byte" if count == 1 else f"{count} bytes"
    for unit, size in (("GiB", 2**30), ("MiB", 2**20), ("KiB", 2**10)):
        if count >= size:
            return f"{count / size:.1f} {unit} ({exact})"
    return exact


def limit_bytes() -> int:
    """The most bytes one fetch writes: what a package can be given."""
    return MAX_GIVEN_FILES_BYTES


def _may_be_over_cap(file: WantedFile) -> bool:
    """Whether a file larger than the cap could still be the named one: the input names no size, and nothing that
    expects the file was read as a record."""
    return not file.sizes and not file.expected_as & READ_AS_A_RECORD


def _could_be(file: WantedFile, size: int) -> bool:
    """Whether a version of ``size`` bytes could be the file, so it is worth reading."""
    return size <= file.cap and (len(file.sizes) != 1 or size in file.sizes)


@dataclass(frozen=True)
class _Search:
    """What the other versions of a key gave: the one that matches, if any; how many were listed; one that does not
    match; and why the search may have missed one (empty when every version was looked at)."""

    stored: StoredBytes | None = None
    listed: int = 0
    rejected: VersionSeen | None = None
    incomplete: str = ""


def _search_versions(reader: ObjectReader, file: WantedFile, skip: str | None) -> _Search:
    try:
        listed = reader.versions(file.key)
    except ObjectNotReadError as exc:
        return _Search(incomplete=f"the versions could not be listed: {exc.reason}")
    incomplete = "there are more versions than the CLI looks at" if listed.more else ""
    rejected: VersionSeen | None = None
    for version in listed.versions:
        if version.version_id == skip:
            continue
        over_cap = version.size > file.cap
        if not _could_be(file, version.size):
            if over_cap and _may_be_over_cap(file):
                incomplete = _VERSION_OVER_CAP
            size = None if over_cap else version.size
            rejected = rejected or VersionSeen(version.version_id, None, size, over_cap)
            continue
        try:
            stored = reader.version(file.key, version.version_id, file.cap + 1)
        except ObjectNotReadError as exc:
            incomplete = f"a version could not be read: {exc.reason}"
            continue
        if _matches(file, stored.content):
            return _Search(stored, len(listed.versions))
        # A version whose digest is known says more than one that was not read.
        if rejected is None or rejected.digest is None:
            rejected = _seen(file, stored)
    return _Search(None, len(listed.versions), rejected, incomplete)


def _with_digest(reader: ObjectReader, file: WantedFile, seen: VersionSeen) -> VersionSeen:
    """``seen`` with its digest, read once when it was not read and is small enough to read."""
    if seen.digest is not None or seen.over_cap or seen.version_id is None:
        return seen
    try:
        return _seen(file, reader.version(file.key, seen.version_id, file.cap + 1))
    except ObjectNotReadError:
        return seen


def _after_deletion(reader: ObjectReader, file: WantedFile) -> _Found:
    search = _search_versions(reader, file, None)
    if search.stored is not None:
        return _fetched(file, search.stored, Latest.DELETED)
    if search.incomplete:
        return _Found(FileResult(file, Outcome.NOT_READ, latest=Latest.DELETED, reason=search.incomplete))
    if not search.listed:
        return _Found(FileResult(file, Outcome.MISSING, latest=Latest.DELETED))
    rejected = None if search.rejected is None else _with_digest(reader, file, search.rejected)
    return _Found(
        FileResult(
            file,
            Outcome.DIFFERS,
            latest=Latest.DELETED,
            rejected_version=rejected,
            reason=_reasons(file, rejected, ""),
        )
    )


def _missing(file: WantedFile) -> _Found:
    never = file.expected_as and file.expected_as <= NEVER_SHOWN_STORED
    return _Found(FileResult(file, Outcome.MISSING, reason=NEVER_STORED_NOTE if never else None))


def _unmatched(file: WantedFile, latest: VersionSeen, incomplete: str) -> _Found:
    """The result when the latest version is not the file and no other version is."""
    if latest.over_cap and _may_be_over_cap(file):
        reason = "; ".join(each for each in (_OVER_CAP, incomplete) if each)
        return _Found(FileResult(file, Outcome.NOT_READ, latest_version=latest, reason=reason))
    return _Found(
        FileResult(
            file,
            Outcome.TOO_LARGE if latest.over_cap else Outcome.DIFFERS,
            latest=Latest.DIFFERS,
            latest_version=latest,
            reason=_reasons(file, latest, incomplete),
        )
    )


def _find(reader: ObjectReader, file: WantedFile) -> _Found:
    try:
        latest = reader.latest(file.key, file.cap + 1)
    except ObjectAbsentError:
        return _missing(file)
    except ObjectDeletedError:
        return _after_deletion(reader, file)
    except ObjectNotReadError as exc:
        return _Found(FileResult(file, Outcome.NOT_READ, reason=exc.reason))
    if _matches(file, latest.content):
        return _fetched(file, latest)
    seen = _seen(file, latest)
    search = _search_versions(reader, file, latest.version_id)
    if search.stored is not None:
        return _fetched(file, search.stored, Latest.DIFFERS, seen)
    return _unmatched(file, seen, search.incomplete)


def _limit_reason() -> str:
    return _LIMIT.format(limit=readable_size(limit_bytes()))


def fetch(reader: ObjectReader, files: Sequence[WantedFile], destination: Destination) -> list[FileResult]:
    """Fetch each of ``files`` and write the ones that match. Return what became of each, in the same order.

    When the bytes to write would come to more than a package can be given, nothing more is read or written.
    """
    results: list[FileResult] = []
    total = 0
    for file in files:
        if total > MAX_GIVEN_FILES_BYTES:
            results.append(FileResult(file, Outcome.LIMIT_REACHED, reason=_limit_reason()))
            continue
        found = _find(reader, file)
        result = found.result
        if found.content is not None:
            total += len(found.content)
            if total > MAX_GIVEN_FILES_BYTES:
                result = replace(result, outcome=Outcome.LIMIT_REACHED, reason=_limit_reason())
            else:
                try:
                    destination.write(file.key, found.content)
                except RecordNotSavedError as exc:
                    result = replace(result, outcome=Outcome.NOT_WRITTEN, reason=exc.message)
        results.append(result)
    return results
