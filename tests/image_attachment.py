"""The contract's admission vectors, as the files a build's attachment is made from: a unit's record and the run's
statement, signed by a development key the vector trust sets list."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.vectors.vector_admission import ADMISSION_CASES, case_inputs
from iltero_schemas.vectors.vector_trust_sets import RUN_STATEMENT_TRUST_SETS, vector_trust_sets

from iltero.assurance.image.build.attachment import UnitRecord
from tests.signing_keys_helper import trust_keys

CASES: dict[str, dict[str, Any]] = {
    case["name"]: case for case in json.loads(ADMISSION_CASES.read_text(encoding="utf-8"))
}
TRUST_SETS = vector_trust_sets(RUN_STATEMENT_TRUST_SETS)
ADMITTED = "admitted_by_the_index_digest"
# The organization the admitted vector's run belongs to.
ORGANIZATION = CASES[ADMITTED]["expectations"]["organization_id"]
# The run and the unit of the admitted vector's record.
RUN_ID = "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43"
UNIT = "root"
# The image the admitted vector's record names, and its one platform image.
IMAGE_DIGEST = CASES[ADMITTED]["image_digest"]


def files_of(name: str) -> tuple[bytes, bytes]:
    """The record and the statement the vector case ``name`` gives."""
    _, record, statement = case_inputs(CASES[name])
    return record, statement


def trust_the_keys_of(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    """Trust the keys the vector case ``name``'s statement is checked under, as the signing keys file."""
    trust_keys(monkeypatch, TRUST_SETS[CASES[name]["trust_set"]])


def unit_record(name: str = ADMITTED, *, unit: str = UNIT) -> UnitRecord:
    """The unit record of the vector case ``name``, as ``image check`` would have left it."""
    record, _ = files_of(name)
    return UnitRecord(unit, record, json.loads(record)["run"]["id"])


def write_records(out_dir: Path, name: str = ADMITTED) -> bytes:
    """Write the record of the vector case ``name`` where ``image check`` writes it. Returns the statement's bytes."""
    record, statement = files_of(name)
    car = out_dir / "units" / UNIT / "car.json"
    car.parent.mkdir(parents=True)
    car.write_bytes(record)
    return statement


def write_record_bytes(out_dir: Path, record: bytes, *, unit: str = UNIT) -> None:
    """Write ``record`` as the record of ``unit`` where ``image check`` writes it."""
    car = out_dir / "units" / unit / "car.json"
    car.parent.mkdir(parents=True)
    car.write_bytes(record)
