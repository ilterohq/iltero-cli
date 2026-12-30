"""The list of files to fetch, and the limits and name rules it must pass before anything is read.

The folder that is written has the layout ``audit package --cited-files`` reads: ``<run id>/<sha256 hex>/<path>``, with
a record at ``<run id>/<sha256 hex>/car.json``.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass, replace
from pathlib import PurePosixPath
from typing import Final

from iltero_schemas.audit_package import (
    MAX_GIVEN_FILES,
    MAX_GIVEN_FILES_BYTES,
    RECORD_FILE_NAME,
    cited_file_store_key,
    record_store_key,
)
from iltero_schemas.canonical.common.encoding import DIGEST_PREFIX
from iltero_schemas.models.common.fields import UUID_PATTERN, MemberPath
from iltero_schemas.models.common.sent_documents import RECORD_LIMITS
from pydantic import TypeAdapter

from iltero.assurance.car.record_package import MAX_MEMBER_BYTES
from iltero.assurance.car.storage_fetch.expected import Expected
from iltero.core.archive import folded_name
from iltero.core.exceptions import InvalidInputError, UsageError

_RUN_FOLDER: Final = re.compile(UUID_PATTERN)
_DIGEST_HEX: Final = re.compile(r"[0-9a-f]{64}")
_MEMBER_PATH: Final = TypeAdapter(MemberPath)


@dataclass(frozen=True)
class WantedFile:
    """One file to fetch.

    ``key`` is ``<run id>/<sha256 hex>/<path>``, both its name in storage below the location and its path below the
    output folder. ``digest`` is the digest its bytes must have. ``sizes`` holds the sizes the input names for that
    digest, and is empty when it names none. ``cap`` is the most bytes the file may hold. ``expected_as`` says what
    expects the file.
    """

    key: str
    digest: str
    sizes: frozenset[int]
    cap: int
    expected_as: frozenset[Expected]


def wanted_file(
    run_id: str, digest: str, path: str, sizes: Collection[int], expected_as: Collection[Expected]
) -> WantedFile:
    """The file of the run ``run_id`` with ``digest`` at ``path``. ``sizes`` holds the sizes named for the digest."""
    if not _RUN_FOLDER.fullmatch(run_id):
        raise InvalidInputError(f"The value {run_id!r} is not a run ID, so it cannot name a folder.")
    if not _DIGEST_HEX.fullmatch(digest.removeprefix(DIGEST_PREFIX)):
        raise InvalidInputError("A file's digest must be sha256: followed by 64 lowercase hexadecimal digits.")
    try:
        _MEMBER_PATH.validate_python(path)
    except ValueError:
        raise InvalidInputError(f"The CLI does not write files at the path {path!r}.") from None
    is_record = path == RECORD_FILE_NAME
    key = record_store_key(run_id, digest) if is_record else cited_file_store_key(run_id, digest, path)
    named = max(sizes, default=None)
    if is_record:
        cap = RECORD_LIMITS.max_bytes
    else:
        cap = MAX_MEMBER_BYTES if named is None else named
    if named is not None and (named > cap or named > MAX_MEMBER_BYTES):
        raise InvalidInputError(f"{path}: The named size, {named} bytes, is more than the CLI reads for one file.")
    return WantedFile(key, digest, frozenset(sizes), cap, frozenset(expected_as))


def checked(files: Iterable[WantedFile]) -> tuple[WantedFile, ...]:
    """``files`` in the order of their keys, each once, after the limits and name rules hold for all of them."""
    by_key: dict[str, WantedFile] = {}
    for file in files:
        seen = by_key.get(file.key)
        by_key[file.key] = file if seen is None else replace(file, expected_as=file.expected_as | seen.expected_as)
    ordered = tuple(by_key[key] for key in sorted(by_key))
    if len(ordered) > MAX_GIVEN_FILES:
        raise InvalidInputError(f"The input names more than {MAX_GIVEN_FILES} files, the most one fetch accepts.")
    if sum(max(file.sizes, default=0) for file in ordered) > MAX_GIVEN_FILES_BYTES:
        raise InvalidInputError(
            f"The files that the input names come to more than {MAX_GIVEN_FILES_BYTES} bytes. Files that a package "
            "already holds count too."
        )
    _refuse_clashing_names(ordered)
    return ordered


def refuse_a_run_folder(location: str, files: Iterable[WantedFile]) -> None:
    """Refuse a ``--from`` that names the folder of a run whose files are wanted, instead of the folder above it.

    Only the ids of those runs are compared, because the right folder can end with an id too: an organization's.
    """
    last = PurePosixPath(location).name
    if last in {PurePosixPath(file.key).parts[0] for file in files}:
        raise UsageError(f"--from names the run folder {last}/. Give the folder above it.")


def _refuse_clashing_names(files: Sequence[WantedFile]) -> None:
    """Refuse two files or two folders that a file system could take for one, and a file whose path another file needs
    as a folder."""
    folded: set[str] = set()
    folders: dict[str, str] = {}
    for file in files:
        path = PurePosixPath(file.key)
        name = folded_name(path)
        if name in folded:
            raise InvalidInputError(f"Two files would have the same name on this system. One of them is {file.key}.")
        folded.add(name)
        for parent in path.parents:
            if folders.setdefault(folded_name(parent), str(parent)) != str(parent):
                raise InvalidInputError(
                    f"Two folders would have the same name on this system. One of them is {parent}."
                )
    for name in folded:
        if name in folders:
            raise InvalidInputError(f"The path of one file lies inside the path of another file: {name}.")
