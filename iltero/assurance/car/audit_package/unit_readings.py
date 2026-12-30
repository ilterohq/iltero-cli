"""Reading the record of each unit folder of one run of an audit package, before any of them is checked.

The cited files are checked first, so the files given beside the package are in place when a record is compared with
its run statement, as the package's own files are.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
from types import MappingProxyType
from typing import Final

from iltero_schemas.admission import NO_KEPT_FILES
from iltero_schemas.audit_package import (
    NO_GIVEN_FILES,
    CitedFiles,
    NotCheckedBecause,
    PackagedRun,
    RecordNotRead,
    RecordRead,
    RecordReading,
    cited_files,
)
from iltero_schemas.models.common.stages import integrity_problems
from iltero_schemas.statement import VerifiedRunStatement, compare_record
from iltero_schemas.statement.reasons import BUNDLE_SIGNING_KEY_NOT_HELD
from iltero_schemas.trust import SigningKey

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.car.audit_package.given_cited import GivenCopyNotPlacedError, GivenForRecord
from iltero.assurance.car.audit_package.given_folder import GivenFolder
from iltero.assurance.car.audit_package.other_record_files import OtherRecordFiles
from iltero.assurance.car.audit_package.read import UnpackedPackage
from iltero.assurance.car.audit_package.scratch_paths import hidden
from iltero.assurance.car.audit_package.unit_result import STOPS_THE_COMMAND
from iltero.assurance.car.kept_files import record_kept_files
from iltero.assurance.car.loaded_record import Record, record_in_run_folder
from iltero.assurance.car.record_package import written_paths_problem
from iltero.core.exceptions import IlteroError

# The cited files of a record that fails its own integrity check: none is opened, so none is held and none is a problem.
NOT_OPENED: Final = CitedFiles((), (), MappingProxyType({}))


@dataclass(frozen=True)
class Checking:
    """What checking the runs of one package needs besides the run: the package, the keys and the given folder."""

    unpacked: UnpackedPackage
    signing_keys_source: SigningKeysSource
    given: GivenFolder | None
    # The path of every file the package's signed list names.
    listed: frozenset[str]

    @property
    def other_record_files(self) -> OtherRecordFiles:
        """The package's other-record files, by path, as the contract asks for them."""
        return OtherRecordFiles(self.unpacked.folder, self.listed)

    def given_for(self, packaged: PackagedRun, record: Record) -> Mapping[str, bytes]:
        if self.given is None:
            return NO_GIVEN_FILES
        return GivenForRecord(
            self.given, record.car, run_id=packaged.run_id, listed=self.listed, scratch=self.unpacked.folder
        )


@dataclass(frozen=True)
class UnitRead:
    """What was read of one unit folder: the digest the package lists for its record file, the record when it can be
    read as one, what the files it cites came to, or a sentence saying why those files could not be checked, and how
    the record compares with the run statement when there is one."""

    folder: str
    listed: str
    record: Record | None
    cited: CitedFiles | str | None
    read: RecordRead | None
    # Why the comparison with the run statement failed, when it did. The record is then read as one the contract
    # cannot compare.
    compare_error: str | None
    # Whether the record holds its own integrity checks, which include that it cites only paths in its own unit's folder
    # and none twice. When it does not, its cited files are never opened. A record that could not be read holds none.
    integrity_holds: bool

    @property
    def not_held(self) -> int:
        return len(self.cited.not_held) if isinstance(self.cited, CitedFiles) else 0

    def for_problems(self) -> RecordRead | RecordNotRead:
        """What the contract checks the run's folder against."""
        return RecordNotRead() if self.read is None else self.read


def differences_of(read: RecordRead | None) -> tuple[str, ...]:
    """How a record differs from its run statement, one sentence each.

    A bundle whose signing key the signing keys file does not list is left out. It is a key that was not given, not a
    difference between the record and the statement. The check of the record says so.
    """
    if read is None:
        return ()
    found = read.comparison.differences
    return tuple(each.problem for each in found if each.reason != BUNDLE_SIGNING_KEY_NOT_HELD)


def read_record(unpacked: UnpackedPackage, packaged: PackagedRun, unit: str) -> Record | None:
    """The record of ``unit``, shown at its path in the package, or ``None`` when it cannot be read as a record.

    The record is read to be verified, so one whose integrity does not hold is still read: the check of it reports
    that. Only a record that cannot be read even so is ``None``.
    """
    listed = packaged.record_files[unit]
    try:
        record = record_in_run_folder(unpacked.folder / listed.name, unpacked.folder / packaged.folder)
    except IlteroError:
        return None
    # A package names its files with "/" on every system, so the path is shown that way on Windows too.
    return dataclasses.replace(record, source=PurePosixPath(listed.name))


def _cited(checking: Checking, packaged: PackagedRun, record: Record) -> CitedFiles | str:
    """The files ``record`` cites, checked against the package and the given folder, or why they could not be."""
    try:
        return cited_files(record.car, packaged, checking.unpacked.package, checking.given_for(packaged, record))
    except GivenCopyNotPlacedError as exc:
        # A given copy with no place is a problem of this record. A refused folder or a failing disk is not.
        return hidden(exc.message, checking.unpacked.folder)


def read_units(
    checking: Checking,
    packaged: PackagedRun,
    statement: VerifiedRunStatement | None,
    keys: Mapping[str, SigningKey],
) -> list[UnitRead]:
    """Each unit folder of the run, in the order of the folders' names. The record is compared with ``statement`` when
    there is one."""
    units = []
    for folder in sorted(packaged.record_files):
        listed = packaged.record_files[folder].prefixed_digest
        record = read_record(checking.unpacked, packaged, folder)
        if record is None:
            units.append(UnitRead(folder, listed, None, None, None, None, False))
            continue
        integrity_holds = not integrity_problems(record.car) and written_paths_problem(record.car) is None
        # The cited files of a record that fails its own integrity check are never opened.
        cited = _cited(checking, packaged, record) if integrity_holds else NOT_OPENED
        read = None
        compare_error = None
        if statement is not None:
            try:
                files = record_kept_files(record) if integrity_holds else NO_KEPT_FILES
                comparison = compare_record(record.car, statement, keys, files)
                read = RecordRead.of(record.car, comparison)
            except STOPS_THE_COMMAND:
                raise
            except IlteroError as exc:
                compare_error = hidden(exc.message, checking.unpacked.folder)
        units.append(UnitRead(folder, listed, record, cited, read, compare_error, integrity_holds))
    return units


def not_checked_reading(unit: UnitRead, because: NotCheckedBecause) -> RecordReading:
    """What the contract's reader finds in a record it did not check, for the reason ``because``."""
    if unit.record is None:
        return RecordReading(unit.folder, unit.listed, None, None, "record_not_read", 0)
    return RecordReading(unit.folder, unit.listed, unit.record.car, None, because, unit.not_held)
