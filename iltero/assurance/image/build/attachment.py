"""The files a pipeline attaches to a build's image: each unit's record and the run's signed statement.

After a tracked build, the CLI reads the records ``image check`` wrote, and checks each of them against the run
statement the server signed, exactly as image admission will check them later. It then writes its own copy of every
file it verified, under fixed names, and an index that tells the program that attaches them which file is which. This
check catches mistakes in the pipeline. Image admission is the control: it checks the attached files again.

Image admission checks more than this does: the server, the verdict, the evidence, the source and the image. The CLI
does not compare the server's address with the server named in the statement. The contract ties the server a statement
names to the key that signed it, and admission checks that server.

Nothing is written unless every unit's record passes. The index takes each digest and size from the bytes in memory
that were checked and written, and never from a file read again.
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from iltero_schemas.admission import AttachedLayers, AttachedLayersRefusedError, check_attached_layers
from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.change_types.image.build import ImageBuild
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.sent_documents import RECORD_LIMITS, SentDocumentError, read_sent_document
from iltero_schemas.models.common.units_file import MAX_UNITS
from iltero_schemas.models.image.attached_build_record import (
    ATTACHED_BUILD_RECORD_ARTIFACT_TYPE,
    RECORD_LAYER_MEDIA_TYPE,
    RUN_STATEMENT_LAYER_MEDIA_TYPE,
)
from iltero_schemas.statement import RUN_STATEMENT_FILE_NAME
from iltero_schemas.trust import SigningKeysFile
from pydantic import ValidationError

from iltero.assurance.bundle.trust import es256_signature_verifies
from iltero.assurance.run.explain import plural
from iltero.assurance.run.layout import CAR_FILE, UNITS_DIR
from iltero.core.exceptions import IntegrityError, InvalidInputError, UsageError
from iltero.core.fs import create_new, ensure_output_dir, read_capped

# The folder under ``--out`` that holds the files to attach. The CLI creates it and never writes into an existing one.
ATTACHMENT_DIR: Final = "attach"
# The index of the files, written last, so its presence means every other file is whole.
INDEX_FILE: Final = "attach.json"
# The files are private to the user who ran the command.
_FILE_MODE: Final = 0o600
# How many problems a refusal names. The message counts the others.
_PROBLEMS_NAMED: Final = 3
_RECORD_NOT_VERIFIED: Final = "run_statement_not_verified"
# Said after a refused statement. The check only catches mistakes, so its message says where the control is.
_REFUSED_STATEMENT_HINT: Final = (
    " This check only catches mistakes. Image admission enforces the decision. If the server changed its signing keys, "
    "get its current signing keys file."
)


@dataclass(frozen=True)
class UnitRecord:
    """One unit's record as ``image check`` wrote it: the unit, the exact bytes and the run it belongs to."""

    unit: str
    data: bytes
    run_id: str


@dataclass(frozen=True)
class Attachment:
    """Everything to write: the files by name in the order written, then the index, and what they are for."""

    run_id: str
    units: tuple[str, ...]
    files: tuple[tuple[str, bytes], ...]
    index: bytes


def record_file_name(unit: str) -> str:
    """The name the CLI gives a unit's copy of its record. A unit's name is lowercase letters, digits, ``_`` and ``-``,
    so the name holds nothing that leaves the folder."""
    return f"{unit}.record.json"


def attachment_dir(out_dir: Path) -> Path:
    """The folder the files to attach are written to."""
    return out_dir / ATTACHMENT_DIR


def refuse_existing_attachment(out_dir: Path) -> None:
    """Stop before anything is fetched when the folder for the files exists already, as a file, a folder or a link."""
    target = attachment_dir(out_dir)
    if os.path.lexists(target):
        raise UsageError(
            f"{target} exists already. The CLI never writes into an existing folder, so remove it or choose another "
            "--out."
        )


def _read_unit(out_dir: Path, unit: str) -> UnitRecord:
    path = out_dir / UNITS_DIR / unit / CAR_FILE
    if not os.path.lexists(path):
        raise InvalidInputError(f"{path}: The unit {unit} has no record. Run `iltero image check` first.")
    data = read_capped(path, RECORD_LIMITS.max_bytes)
    try:
        # The contract's strict reader: canonical JSON within the record's limits, then the record's own checks.
        car = CAR.model_validate(
            read_sent_document(data, size_bytes=len(data), named_digest=digest(data), limits=RECORD_LIMITS)
        )
    except (SentDocumentError, ValidationError, RecursionError, UnicodeError):
        raise InvalidInputError(f"{path}: This is not a record that this CLI reads.") from None
    if not isinstance(car.change, ImageBuild):
        raise InvalidInputError(f"{path}: This is not the record of an image build.")
    if car.unit != unit:
        raise InvalidInputError(f"{path}: The record is for unit {car.unit}, not for the folder's unit {unit}.")
    return UnitRecord(unit, data, car.run.id)


def read_unit_records(out_dir: Path) -> list[UnitRecord]:
    """The record of every unit under ``out_dir``, which must all belong to one run. A missing or oversized record,
    a record that is not one, and records of two runs are input errors. Nothing is fetched or written."""
    units_dir = out_dir / UNITS_DIR
    if not units_dir.is_dir():
        raise InvalidInputError(
            f"{units_dir}: There are no records here. Run `iltero image check` with --out {out_dir} first."
        )
    names = sorted(entry.name for entry in os.scandir(units_dir))
    if not names:
        raise InvalidInputError(f"{units_dir}: This folder holds no unit's record.")
    if len(names) > MAX_UNITS:
        raise InvalidInputError(f"{units_dir}: This folder holds more than {MAX_UNITS} units.")
    records = [_read_unit(out_dir, name) for name in names]
    if len({record.run_id for record in records}) != 1:
        raise InvalidInputError(
            f"{units_dir}: The records belong to more than one run, so the CLI cannot attach any of them."
        )
    return records


def _refusal(unit: str, error: AttachedLayersRefusedError) -> str:
    hint = _REFUSED_STATEMENT_HINT if error.reason == _RECORD_NOT_VERIFIED else ""
    return f"Unit {unit}: {error.sentence}.{hint}"


def _problems_of_the_run(layers: AttachedLayers, *, organization_id: str) -> list[str]:
    """What is wrong with the run the statement is about. The contract's check of the layers already refuses a record
    of another run than the statement's, so the run's id is not compared again."""
    run = layers.statement.statement.predicate.run
    problems = []
    if run.organization_id != organization_id:
        problems.append("The run statement is for a different organization from the one this project is linked to.")
    if run.ending != "closed":
        problems.append(f"The run did not end closed (it ended {run.ending}), so its records are not a finished build.")
    return problems


def _checked(record: UnitRecord, statement: bytes, signing_keys: SigningKeysFile) -> AttachedLayers | str:
    """The checked layers of ``record``, or the sentence that says why they fail."""
    try:
        return check_attached_layers(
            record.data,
            statement,
            keys=signing_keys.keys,
            signature_check=es256_signature_verifies,
        )
    except AttachedLayersRefusedError as error:
        return _refusal(record.unit, error)


def _layer(file: str, media_type: str, data: bytes) -> dict[str, object]:
    """One layer of the index, from the exact bytes the CLI writes to ``file``."""
    return {"file": file, "media_type": media_type, "digest": digest(data), "size": len(data)}


def _unit_entry(record: UnitRecord, layers: AttachedLayers, statement: bytes) -> dict[str, object]:
    build = layers.record.change
    if not isinstance(build, ImageBuild) or digest(record.data) != layers.record_digest:
        raise IntegrityError(f"Unit {record.unit}: The checked record is not the record that was read.")
    return {
        "unit": record.unit,
        "subjects": [build.image.digest, *build.platform_digests],
        "layers": [
            _layer(record_file_name(record.unit), RECORD_LAYER_MEDIA_TYPE, record.data),
            _layer(RUN_STATEMENT_FILE_NAME, RUN_STATEMENT_LAYER_MEDIA_TYPE, statement),
        ],
    }


def build_attachment(
    records: Sequence[UnitRecord], statement: bytes, signing_keys: SigningKeysFile, *, organization_id: str
) -> Attachment:
    """Check every record of the run against ``statement`` and return the files to write. Raise an integrity failure
    that names the problems unless every record passes, so a partial result never exists.
    ``signing_keys`` is the server's signing keys file, which the caller has checked is not expired.

    ``organization_id`` is the organization the project is linked to. The statement must be for it, for the records'
    run, and for a run that ended closed. It must also list no unit whose record is missing.
    """
    problems: list[str] = []
    checked: list[tuple[UnitRecord, AttachedLayers]] = []
    for record in records:
        result = _checked(record, statement, signing_keys)
        if isinstance(result, str):
            problems.append(result)
            continue
        checked.append((record, result))
        for problem in _problems_of_the_run(result, organization_id=organization_id):
            if problem not in problems:
                problems.append(problem)
    if checked:
        held = {record.unit for record in records}
        listed = [subject.name for subject in checked[0][1].statement.statement.subject]
        problems.extend(
            f"The run statement lists unit {name}, which has no record here." for name in listed if name not in held
        )
    if problems:
        more = len(problems) - _PROBLEMS_NAMED
        raise IntegrityError(
            " ".join(problems[:_PROBLEMS_NAMED])
            + (f" {plural(more, 'more problem', 'more problems')}." if more > 0 else "")
        )
    run_id = records[0].run_id
    entries = [_unit_entry(record, layers, statement) for record, layers in checked]
    index = canonical_bytes({"run_id": run_id, "artifact_type": ATTACHED_BUILD_RECORD_ARTIFACT_TYPE, "units": entries})
    files = (
        *((record_file_name(record.unit), record.data) for record in records),
        (RUN_STATEMENT_FILE_NAME, statement),
    )
    return Attachment(run_id, tuple(record.unit for record in records), files, index)


def write_attachment(out_dir: Path, attachment: Attachment) -> Path:
    """Write the files, then the index, into a new folder under ``out_dir``, and return the folder. Each file is
    created new, privately and whole, and the CLI refuses to replace one. The index comes last. A folder that appears
    after the first check is still refused, when the CLI creates the folder, as files that could not be written."""
    refuse_existing_attachment(out_dir)
    target = ensure_output_dir(attachment_dir(out_dir), must_be_new=True)
    for name, data in attachment.files:
        create_new(target / name, data, mode=_FILE_MODE)
    create_new(target / INDEX_FILE, attachment.index, mode=_FILE_MODE)
    return target
