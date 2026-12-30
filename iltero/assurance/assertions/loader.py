"""Read assertion documents from files and directories.

A path is one YAML file or a directory. A directory is searched for
``*.yaml`` and ``*.yml`` files, sub-directories included, in name order;
other entries are ignored. Every file is read through the same guarded
reader as any other input (no links, a size cap) and parsed by the shared
contract. Nothing stops at the first problem: every file is looked at, and
every problem is reported with the file and the key it was found at, so an
author fixes them in one round. Only a path given on the command line that
cannot be used at all (missing, a link, too deep, too many files) stops the
load before it starts.
"""

from __future__ import annotations

import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from iltero_schemas.ast import Assertion, AssertionSyntaxError, parse_document, source_digest
from iltero_schemas.ast.document import MAX_DOCUMENT_BYTES, DocumentError
from iltero_schemas.canonical import CanonicalizationError, digest_of
from iltero_schemas.models.common.assertion import Target as DeclaredTarget
from pydantic import TypeAdapter

from iltero.assurance.documents import parsed_document
from iltero.config.sources import ASSERTION_SUFFIXES as SUFFIXES
from iltero.core.exceptions import InvalidInputError
from iltero.core.fs import is_link, open_ro

# A directory of assertions is small; these stop a stray path from turning a
# load into a walk of the machine.
MAX_FILES = 1000
MAX_DEPTH = 8
# The key reported for a problem with the file itself rather than its content.
FILE_KEY = "file"


@dataclass(frozen=True)
class Problem:
    """One thing wrong with one file: where in the file, and what."""

    file: Path
    key: str
    message: str

    def __str__(self) -> str:
        return f"{self.file}: {self.key}: {self.message}"


# Reads an assertion's target in the contract's document form, which says which resource types it names.
_DECLARED_TARGET: Final[TypeAdapter[DeclaredTarget]] = TypeAdapter(DeclaredTarget)


@dataclass(frozen=True)
class LoadedAssertion:
    """A parsed assertion, the bytes it was parsed from, and its two digests."""

    file: Path
    # The document as it was read: what a record retains, so nothing is re-read after it was parsed.
    document: bytes
    assertion: Assertion
    # What the rule claims, in words; not part of the AST, so kept beside it.
    title: str
    # Over the logic (the AST): what a compiled module is checked against.
    source_digest: str
    # Over everything the document says, title included, as read.
    document_digest: str
    # What a person does to make a failing subject meet it, when its author says. Not part of the AST either.
    remediation: str | None
    # What the document says the assertion is about, in the contract's document form.
    declared_target: DeclaredTarget


@dataclass(frozen=True)
class LoadResult:
    """Every assertion that loaded, and every problem found; either list may be empty."""

    assertions: tuple[LoadedAssertion, ...]
    problems: tuple[Problem, ...]

    @property
    def ok(self) -> bool:
        return not self.problems


def _files_under(directory: Path, depth: int, files: list[Path], problems: list[Problem]) -> None:
    if depth > MAX_DEPTH:
        raise InvalidInputError(f"{directory}: The folders are nested more than {MAX_DEPTH} deep.")
    try:
        entries = sorted(directory.iterdir())
    except OSError as exc:
        raise InvalidInputError(f"{directory}: The CLI cannot list this folder: {exc.strerror}.") from exc
    for entry in entries:
        try:
            st = entry.lstat()
        except OSError as exc:
            raise InvalidInputError(f"{entry}: The CLI cannot examine this file: {exc.strerror}.") from exc
        if stat.S_ISDIR(st.st_mode):
            _files_under(entry, depth + 1, files, problems)
        elif entry.suffix in SUFFIXES:
            if is_link(st):
                problems.append(Problem(entry, FILE_KEY, "is a link, so the CLI does not read it"))
            elif not stat.S_ISREG(st.st_mode):
                problems.append(Problem(entry, FILE_KEY, "is not a regular file"))
            else:
                files.append(entry)
        if len(files) > MAX_FILES:
            raise InvalidInputError(f"{directory}: This folder holds more than {MAX_FILES} assertion files.")


def expand(paths: list[Path]) -> tuple[list[Path], list[Problem]]:
    """The files named by ``paths`` (directories searched, each file once) and the entries that were refused."""
    files: list[Path] = []
    problems: list[Problem] = []
    for path in paths:
        try:
            st = path.lstat()
        except OSError as exc:
            raise InvalidInputError(f"{path}: {exc.strerror}") from exc
        if is_link(st):
            raise InvalidInputError(f"{path} is a link. The CLI does not read links.")
        if stat.S_ISDIR(st.st_mode):
            _files_under(path, 1, files, problems)
        elif stat.S_ISREG(st.st_mode):
            files.append(path)
        else:
            raise InvalidInputError(f"{path}: This is not a file or a folder.")
    unique: list[Path] = []
    seen: set[Path] = set()
    for file in files:
        resolved = file.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(file)
    return unique, problems


def _read(path: Path) -> bytes:
    with open_ro(path) as handle:
        data = handle.read(MAX_DOCUMENT_BYTES + 1)
    if len(data) > MAX_DOCUMENT_BYTES:
        raise InvalidInputError(f"larger than {MAX_DOCUMENT_BYTES} bytes")
    try:
        data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InvalidInputError(f"not UTF-8 text ({exc.reason} at byte {exc.start})") from exc
    return data


def load_file(path: Path) -> LoadedAssertion | list[Problem]:
    """Parse one file: the assertion, or the problems that stop it."""
    try:
        data = _read(path)
    except InvalidInputError as exc:
        return [Problem(path, FILE_KEY, exc.message)]
    return load_bytes(path, data)


def load_bytes(path: Path, data: bytes) -> LoadedAssertion | list[Problem]:
    """Parse one document already read, named ``path``: the assertion, or the problems that stop it."""
    try:
        document = parsed_document(data.decode("utf-8"))
        assertion = parse_document(document)
        metadata = document["metadata"]
        remediation = str(metadata["remediation"]) if "remediation" in metadata else None
        # parse_document has already checked the whole document, its target included.
        declared_target = _DECLARED_TARGET.validate_python(document["spec"]["target"])
        return LoadedAssertion(
            path,
            data,
            assertion,
            str(metadata["title"]),
            source_digest(assertion),
            digest_of(document),
            remediation,
            declared_target,
        )
    except InvalidInputError as exc:
        return [Problem(path, FILE_KEY, exc.message)]
    except UnicodeDecodeError as exc:
        return [Problem(path, FILE_KEY, f"is not UTF-8 text ({exc.reason} at byte {exc.start})")]
    except DocumentError as exc:
        return [Problem(path, "document", str(exc))]
    except CanonicalizationError as exc:
        return [Problem(path, "document", f"has no canonical form: {exc}")]
    except AssertionSyntaxError as exc:
        return [Problem(path, issue.path, issue.message) for issue in exc.issues]


def load_assertions(paths: list[Path]) -> LoadResult:
    """Load every assertion under ``paths``; problems are collected, not raised."""
    files, problems = expand(paths)
    loaded: list[LoadedAssertion] = []
    for file in files:
        outcome = load_file(file)
        if isinstance(outcome, LoadedAssertion):
            loaded.append(outcome)
        else:
            problems.extend(outcome)
    return LoadResult(tuple(loaded), tuple(problems))
