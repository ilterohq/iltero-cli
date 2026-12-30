"""A record as verification reads it: the record, its bytes, and the directory its cited files are read from."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path, PurePath
from typing import Any

from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.kept_bundles import KEY_NOT_IN_THE_TRUST_SET
from iltero_schemas.models.common.numbered_files import FileNotGiven
from iltero_schemas.statement import RUN_STATEMENT_FILE_NAME

from iltero.assurance.car.record_package import (
    CAR_FILE,
    MANIFEST_FILE,
    MAX_MEMBER_BYTES,
    read_member,
    read_record_package,
    read_record_to_verify,
    refuse_a_repeated_path,
)
from iltero.assurance.run.layout import RUN_FILE, UNITS_DIR
from iltero.core.exceptions import InvalidInputError
from iltero.core.fs import read_capped


@dataclass(frozen=True)
class Problem:
    """One thing that does not hold, named by where it was found."""

    where: str
    message: str
    # The CLI's own words, for a ``message`` whose wording the contract decides. The checks read ``message``.
    words: str | None = None

    @property
    def said(self) -> str:
        """What a reader is told is wrong."""
        return self.message if self.words is None else self.words

    @property
    def not_given(self) -> bool:
        """Whether this is only something that was not given: a signing key, or a file of a runtime check."""
        return isinstance(self.message, FileNotGiven) or self.message == KEY_NOT_IN_THE_TRUST_SET

    def __str__(self) -> str:
        # A file that is not given reads as a sentence about the file: "<path> is not given. …".
        return f"{self.where} {self.said}" if isinstance(self.message, FileNotGiven) else f"{self.where}: {self.said}"


@dataclass(frozen=True)
class Record:
    """A record and where its evidence sits: a record package's own directory, or the directory the run wrote."""

    car: CAR
    document: dict[str, Any]
    bytes: bytes
    root: Path
    # Where the reader is told the record is: a file on disk, or a path inside an audit package.
    source: PurePath
    manifest: dict[str, str] | None
    # In a record package, the path each path field held before packaging; ``None`` for a record that is not packaged.
    unpackaged_paths: dict[str, str] | None


def _is_regular_file(path: Path) -> bool:
    """Whether ``path`` is a regular file itself, not a link to one."""
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def evidence_root(car_file: Path, unit: str) -> Path:
    """What the record's paths are relative to.

    A run names every file relative to the directory it was given and keeps
    each unit's record at ``units/<unit>/`` under it, so a record sitting
    there is read from two levels up — confirmed by the run's own file being
    there. A run folder of an audit package holds the run statement the server
    signed instead of ``run.json``, so that file confirms it too. A record
    anywhere else is read relative to itself.

    In a run folder of an audit package there is no ``run.json``, so the check
    of the record's scope against it is skipped there.
    """
    directory = car_file.parent
    root = directory.parent.parent
    if directory.name == unit and directory.parent.name == UNITS_DIR:
        if (root / RUN_FILE).is_file() or _is_regular_file(root / RUN_STATEMENT_FILE_NAME):
            return root
    return directory


def load_record(target: Path) -> Record:
    """The record at ``target``: a record package directory, a unit directory, or a ``car.json``."""
    if target.is_dir():
        if (target / MANIFEST_FILE).exists():
            package = read_record_package(target)
            data = read_member(target, CAR_FILE)
            return Record(
                package.car,
                package.document,
                data,
                target,
                target / CAR_FILE,
                package.manifest,
                package.unpackaged_paths,
            )
        target = target / CAR_FILE
    car, document = read_record_to_verify(target)
    refuse_a_repeated_path(target, car)
    root = evidence_root(target, car.unit)
    return Record(car, document, target.read_bytes(), root, target, None, None)


def read_cited(record: Record, path: str, *, max_bytes: int = MAX_MEMBER_BYTES) -> bytes | None:
    """One cited file, or ``None`` when it cannot be read as one or is larger than ``max_bytes``."""
    try:
        return read_member(record.root, path, max_bytes=max_bytes)
    except (OSError, InvalidInputError):
        return None


def record_in_run_folder(car_file: Path, run_folder: Path) -> Record:
    """The record at ``car_file``, which sits in ``units/<unit>/`` of ``run_folder``, an audit package's run folder.

    The record is read to be verified: its integrity problems are not acted on here, so the caller can report them. That
    includes a path outside its own unit's folder and a path listed twice. Its paths are counted from ``run_folder``,
    which holds the files it cites. It is not a record package, so it has no manifest.
    """
    car, document = read_record_to_verify(car_file)
    return Record(car, document, read_capped(car_file, MAX_MEMBER_BYTES), run_folder, car_file, None, None)
