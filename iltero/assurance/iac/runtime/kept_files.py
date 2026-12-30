"""The files a runtime check's record kept, read the way the contract checks them.

A runtime check keeps the one report of the deployed resources the pipeline supplied, the observations read from it,
the applied identities documents it was resolved against, and the run's document of the resources that resolve to no
unit. The report and the observations are sent files. The CLI reads each with the contract's own reader and limits, so
every reader decides alike, and it never reads more of one than its limit allows. The applied identities documents
and the unresolved resources document are read up to one byte more than the size the record's register gives them, so
the contract can refuse a file whose length differs. A file that cannot be read this way is left out, and the
contract then reports whatever rested on it. A file that is there but cannot be opened stops the command.
"""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.kept_files import NO_EVALUATION_FILES, NO_RESOLUTION_FILES, KeptFiles
from iltero_schemas.models.common.numbered_files import FileLimits
from iltero_schemas.models.common.record_files import EvidenceRef
from iltero_schemas.models.common.sent_documents import SentDocumentError, read_sent_document
from iltero_schemas.models.iac.runtime_evaluation_files import EVALUATION_FILE_LIMITS, EVALUATION_FILE_REF_ID_FOLDER
from iltero_schemas.models.iac.runtime_resolution_files import RESOLUTION_FILE_LIMITS, RESOLUTION_FILE_REF_ID_FOLDER
from iltero_schemas.models.iac.runtime_resolutions import READ_DOCUMENT_LIMITS, parse_kept_document, register_size_of
from iltero_schemas.models.iac.scanner_check_mapping import ScannerCheckMapping
from iltero_schemas.models.iac.scanner_evidence_reading import mapping_copy
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.models.iac.sent_document_limits import sent_document_limits
from iltero_schemas.models.iac.stage_files import sent_documents
from iltero_schemas.models.iac.unresolved_resources import UnresolvedResources
from pydantic import ValidationError

from iltero.assurance.car.loaded_record import Record, read_cited
from iltero.assurance.car.record_package import read_member, resolve_member
from iltero.core.exceptions import IntegrityError, InvalidInputError
from iltero.core.fs import is_link, open_ro
from iltero.core.strict_json import strict_loads

# The names of the sent documents of a runtime stage that the contract reads as report and observations.
_REPORT = "scanner_report"
_OBSERVATIONS = "scanner_observations"


def _unreadable(what: str, path: Path, reason: str) -> InvalidInputError:
    """The refusal for a file the record lists that is there but cannot be read, so nothing can be said of it."""
    return InvalidInputError(f"The CLI cannot {what} {path}: {reason}. The record was not verified.")


def numbered_file_bytes(root: Path, name: str, limit: int) -> bytes:
    """The bytes of the evaluation, resolution, applied identities or unresolved resources file the record lists at
    ``name`` under ``root``, at most ``limit`` of them.

    ``KeyError`` says the file is not there: it does not exist, or a folder on the way does not. A link, a link on the
    way, a folder or a device gives no bytes, so the contract refuses it as not the file its digest names. A file that
    is there but cannot be opened or read raises ``InvalidInputError``, so it is never reported as missing.
    """
    try:
        target = resolve_member(root, name)
    except InvalidInputError:
        return b""
    try:
        found = os.lstat(target)
    except (FileNotFoundError, NotADirectoryError):
        raise KeyError(name) from None
    except OSError as exc:
        raise _unreadable("open", target, exc.strerror or "an error") from exc
    if is_link(found) or not stat.S_ISREG(found.st_mode):
        return b""
    try:
        with open_ro(target) as handle:
            return handle.read(limit)
    except InvalidInputError as exc:
        # Opening refuses a file that cannot be opened, and one that is no longer the file that was just seen. It says
        # which, so its reason is passed on once.
        raise InvalidInputError(f"{exc.message.rstrip('.')}. The record was not verified.") from exc
    except OSError as exc:
        raise _unreadable("read", target, exc.strerror or "an error") from exc


class CitedRuntimeFiles(Mapping[str, bytes]):
    """The files of one kind (evaluations or resolutions) that a runtime check's record cites, by digest, each read
    only when it is asked for. ``folder`` is the start of the name the record's register gives each file of the kind,
    and ``kind`` says in a message which kind it is.

    The files can hold hundreds of megabytes together, and the contract reads them one at a time, so none is opened
    until the contract asks for it. A file is read up to one byte more than the smaller of the register's size for it
    and the most a file may hold, which is enough for the contract to see that it is longer. Only a file that is truly
    not there is not given. A file that cannot be opened or read stops the command.

    Each file is remembered by what the first read of it found. A later read that finds something else means the file
    changed under the CLI, and that is an integrity failure.
    """

    def __init__(self, record: Record, folder: str, kind: str, limits: FileLimits) -> None:
        self._record = record
        self._bytes_per_file = limits.bytes_per_file
        self._kind = kind
        self._cited = {ref.digest: ref for ref in record.car.evidence_refs if ref.ref_id.startswith(folder)}
        self._first_found: dict[str, str | None] = {}

    def __getitem__(self, digest: str) -> bytes:
        ref = self._cited[digest]
        limit = min(ref.size_bytes, self._bytes_per_file) + 1
        try:
            data = numbered_file_bytes(self._record.root, ref.path, limit)
        except KeyError:
            self._remember(digest, None)
            raise KeyError(digest) from None
        self._remember(digest, hashlib.sha256(data).hexdigest())
        return data

    def _remember(self, digest: str, found: str | None) -> None:
        if self._first_found.setdefault(digest, found) != found:
            raise IntegrityError(f"One of the {self._kind} files changed while the CLI read it.")

    def __contains__(self, digest: object) -> bool:
        return digest in self._cited

    def __iter__(self) -> Iterator[str]:
        return iter(self._cited)

    def __len__(self) -> int:
        return len(self._cited)


@dataclass(frozen=True)
class RuntimeKeptFiles:
    """The files of a runtime check that the contract's check reads. Identities documents are bytes by register
    digest. The report is parsed by register digest, the observations by the path the record names them by, and the
    scanner check mappings by the path of their copy. The files of evaluations and of resolutions are read one at a
    time, when asked for."""

    identities: dict[str, bytes]
    reports: dict[str, Any]
    observations: dict[str, Any]
    mappings: dict[str, Any]
    evaluation_files: Mapping[str, bytes]
    resolution_files: Mapping[str, bytes]

    def as_kept_files(self) -> KeptFiles:
        """These files as the contract's ``KeptFiles``, with nothing else kept."""
        return KeptFiles(
            scanner_check_mappings=self.mappings,
            observations=self.observations,
            reports=self.reports,
            plans={},
            plan_readings={},
            assertions={},
            local_exceptions={},
            served_exceptions={},
            inputs={},
            evaluation_files=self.evaluation_files,
            resolution_files=self.resolution_files,
            identities=self.identities,
            build_metadata={},
            attestations={},
            served_bundles={},
            platform_manifests={},
            package_counts={},
            vulnerability_database_metadata={},
            image_indexes={},
        )


def _read_up_to_one_byte_over(record: Record, ref: EvidenceRef, most: int) -> bytes | None:
    """The file ``ref`` lists, read up to one byte more than the smaller of the register's size for it and ``most``.
    That is enough for the contract to see that the file is longer than the register says, and no more bytes are held.
    ``None`` when the file is not there."""
    try:
        return numbered_file_bytes(record.root, ref.path, min(ref.size_bytes, most) + 1)
    except KeyError:
        return None


def kept_identities(record: Record, change: IacRuntimeCheck) -> dict[str, bytes]:
    """The applied identities documents and the unresolved resources document that could be read, by register digest.
    Each is read only up to one byte more than the register's size for it, or than the most the contract allows a
    document of its kind, whichever is smaller. A larger file is left to the contract to refuse."""
    applied = {entry.digest for entry in change.applied_identities}
    limits = {digest: READ_DOCUMENT_LIMITS["resource_identities"].max_bytes for digest in applied}
    limits[change.unresolved_resources_digest] = READ_DOCUMENT_LIMITS["unresolved_resources"].max_bytes
    return {
        ref.digest: data
        for ref in record.car.evidence_refs
        if ref.digest in limits and (data := _read_up_to_one_byte_over(record, ref, limits[ref.digest])) is not None
    }


def _mapping(record: Record, path: str) -> Any:
    data = read_cited(record, path)
    if data is None:
        return None
    try:
        return strict_loads(data)
    except (ValueError, RecursionError):
        return None


def _read_sent(
    record: Record, change: IacRuntimeCheck, wanted: frozenset[str]
) -> Iterator[tuple[str, EvidenceRef, Any]]:
    """Each file of the runtime stage that is one of the sent documents named in ``wanted``, read as the contract reads
    it: within its limits and with the digest the record gives it. A file that cannot be read this way is left out."""
    limits = sent_document_limits(change.activity, Stage.RUNTIME).documents
    for name, ref in sent_documents(record.car, Stage.RUNTIME):
        if name not in wanted:
            continue
        # A file over its limit is not read. The contract works from the register's sizes, so it reports the file as
        # not given.
        try:
            data = read_member(record.root, ref.path, max_bytes=limits[name].max_bytes)
            document = read_sent_document(data, size_bytes=ref.size_bytes, named_digest=ref.digest, limits=limits[name])
        except (OSError, InvalidInputError, SentDocumentError):
            continue
        yield name, ref, document


def runtime_kept_files(record: Record, change: IacRuntimeCheck) -> RuntimeKeptFiles:
    """Every kept file of a runtime check that could be read."""
    reports: dict[str, Any] = {}
    observations: dict[str, Any] = {}
    for name, ref, document in _read_sent(record, change, frozenset({_REPORT, _OBSERVATIONS})):
        if name == _REPORT:
            reports[ref.digest] = document
        else:
            observations[ref.path] = document
    scanners = record.car.stages[Stage.RUNTIME].scanners
    mappings = {
        used.copy_path: found
        for used in (scanners.scanner_check_mappings if scanners is not None else [])
        if (found := _mapping(record, used.copy_path)) is not None
    }
    return RuntimeKeptFiles(
        kept_identities(record, change),
        reports,
        observations,
        mappings,
        CitedRuntimeFiles(record, EVALUATION_FILE_REF_ID_FOLDER, "evaluation", EVALUATION_FILE_LIMITS),
        CitedRuntimeFiles(record, RESOLUTION_FILE_REF_ID_FOLDER, "resolution", RESOLUTION_FILE_LIMITS),
    )


@dataclass(frozen=True)
class ReadingFiles:
    """The files a report needs to describe a reading, and nothing else: the scanner's observations, the scanner check
    mappings the stage applied, and the run's document of unresolved resources."""

    # ``None`` when the stage names no observations, or any one is missing, has another digest or cannot be read.
    observations: list[ScannerObservations] | None
    # The mappings that are kept, match the digest and details the record gives them, and can be read.
    mappings: list[ScannerCheckMapping]
    # How many mappings the stage applied.
    mappings_applied: int
    # ``None`` when the record keeps no readable document with the digest it names.
    unresolved: UnresolvedResources | None


def _observations_of(record: Record, change: IacRuntimeCheck) -> list[ScannerObservations] | None:
    scanners = record.car.stages[Stage.RUNTIME].scanners
    if scanners is None or not scanners.reports:
        return None
    documents = {ref.path: document for _, ref, document in _read_sent(record, change, frozenset({_OBSERVATIONS}))}
    found: list[ScannerObservations] = []
    for report in scanners.reports:
        document = documents.get(report.observations)
        if document is None:
            return None
        try:
            found.append(ScannerObservations.model_validate(document))
        except ValidationError:
            return None
    return found


def _mappings_of(record: Record) -> tuple[list[ScannerCheckMapping], int]:
    """The applied mappings the contract accepts as the record describes them, and how many were applied."""
    scanners = record.car.stages[Stage.RUNTIME].scanners
    applied = [] if scanners is None else scanners.scanner_check_mappings
    documents = {used.copy_path: found for used in applied if (found := _mapping(record, used.copy_path)) is not None}
    files = RuntimeKeptFiles({}, {}, {}, documents, NO_EVALUATION_FILES, NO_RESOLUTION_FILES).as_kept_files()
    accepted = [copy for used in applied if (copy := mapping_copy(used, files)[0]) is not None]
    return accepted, len(applied)


def reading_files(record: Record, change: IacRuntimeCheck) -> ReadingFiles:
    """The files that describe the reading of a runtime check, each read once and no other."""
    named = change.unresolved_resources_digest
    limit = READ_DOCUMENT_LIMITS["unresolved_resources"].max_bytes
    refs = [ref for ref in record.car.evidence_refs if ref.digest == named]
    data = None if not refs else _read_up_to_one_byte_over(record, refs[0], limit)
    unresolved = (
        None
        if data is None
        else parse_kept_document(
            data, named, UnresolvedResources, "unresolved_resources", register_size_of(record.car, named)
        )
    )
    mappings, applied = _mappings_of(record)
    return ReadingFiles(
        _observations_of(record, change),
        mappings,
        applied,
        unresolved if isinstance(unresolved, UnresolvedResources) else None,
    )
