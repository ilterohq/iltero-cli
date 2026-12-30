"""The other records of the sample unit, and run statements that list them, for the tests of the comparison."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.run_statement import RunStatement
from iltero_schemas.statement import read_run_statement
from iltero_schemas.statement.envelope import read_envelope
from iltero_schemas.vectors.paths import VECTORS

from tests.unit.assurance.car.audit_package.packages import RECORD, SAMPLE_RUN

_VECTOR_ROOT: Final = Path(str(VECTORS))
OTHER_DIRECTORY: Final = "another/directory"


def sample_document() -> dict[str, Any]:
    document: dict[str, Any] = json.loads((_VECTOR_ROOT / "records" / RECORD).read_text(encoding="utf-8"))
    return document


def record_bytes(document: dict[str, Any]) -> bytes:
    """The bytes a store keeps for a record: its canonical JSON."""
    return canonical_bytes(document)


def record_digest(document: dict[str, Any]) -> str:
    return digest(record_bytes(document))


def another_directory() -> dict[str, Any]:
    """The sample record with another project directory. It holds its integrity checks, and disagrees with the sample
    about the subject, which does not change between the records of a unit."""
    document = sample_document()
    document["subject"]["project_directory"] = OTHER_DIRECTORY
    CAR.model_validate(document)
    return document


def another_plan_stage() -> dict[str, Any]:
    """The sample record with another compiler version at its plan stage. It holds its integrity checks, and holds the
    plan stage differently from the sample, which is not a part that never changes between the records of a unit."""
    document = sample_document()
    document["stages"]["plan"]["compiler"]["version"] = "9.9.9"
    CAR.model_validate(document)
    return document


def hex_of(named: str) -> str:
    return named.removeprefix("sha256:")


def given_folder(folder: Path, files: dict[str, bytes], run_id: str = SAMPLE_RUN) -> Path:
    """A folder as a run's store keeps files: each file at its name below the run's folder, which is
    ``<sha256 hex>/<path>`` for a file a store keeps."""
    (folder / run_id).mkdir(parents=True)
    for name, data in files.items():
        (folder / run_id / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / run_id / name).write_bytes(data)
    return folder


def stored(data: bytes) -> dict[str, bytes]:
    """The record ``data`` as a store keeps it: at ``<64 hexadecimal digits of its sha256>/car.json``."""
    return {f"{hashlib.sha256(data).hexdigest()}/car.json": data}


def statement_listing(
    *, counting: Sequence[str] = (), accepted: Sequence[str] = (), conflicting: Sequence[str] = ()
) -> RunStatement:
    """The sample run statement. Each record in ``counting`` replaces the record that counts at one of the first stages,
    in order. Each record in ``accepted`` is also accepted at the plan stage without counting, and each in
    ``conflicting`` is listed as an upload that conflicted with the record that counts there."""
    raw = (_VECTOR_ROOT / "run_statements" / RECORD).read_bytes()
    document = read_run_statement(read_envelope(raw).payload).model_dump(mode="json", by_alias=True)
    stages = document["predicate"]["units"][0]["stages"]
    for stage, named in zip(stages, counting, strict=False):
        stage["accepted_records"][0]["digest"] = named
    plan = stages[0]
    template = dict(plan["accepted_records"][0])
    plan["accepted_records"] += [{**template, "digest": each, "counts": False} for each in accepted]
    plan["conflicting_uploads"] = sorted(conflicting)
    return RunStatement.model_validate(document)
