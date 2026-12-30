"""Every file the contract expects a run to hold says what expects it."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

from iltero_schemas.audit_package import run_store_files
from iltero_schemas.models.common.car import CAR
from iltero_schemas.statement import read_run_statement
from iltero_schemas.statement.envelope import read_envelope
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.storage_fetch.expected import Expected, expected_files

_ROOT = Path(str(VECTORS))


def _digest(character: str) -> str:
    return "sha256:" + character * 64


def _car(name: str) -> CAR:
    return CAR.model_validate(json.loads((_ROOT / "records" / name).read_text(encoding="utf-8")))


def test_every_key_of_every_vector_run_has_a_reason() -> None:
    names = [f"iac/{path.name}" for path in sorted((_ROOT / "run_statements" / "iac").glob("*.json"))]
    assert names
    for name in names:
        statement = read_run_statement(read_envelope((_ROOT / "run_statements" / name).read_bytes()).payload)
        car = _car(name)
        files = run_store_files([car], cast(Any, SimpleNamespace(statement=statement)))
        assert set(expected_files([car], statement.predicate)) == files, name


def test_each_part_of_a_run_statement_gives_its_own_reason() -> None:
    car = _car("iac/tracked_run_deployed.json")
    ref = car.evidence_refs[0]
    entry = lambda character: [SimpleNamespace(digest=_digest(character))]  # noqa: E731
    gaps = SimpleNamespace(
        refused_records=entry("3"),
        refused_uploads=entry("4"),
        records_not_checked=entry("5"),
        upload_budget_exceeded=SimpleNamespace(received_digest=_digest("6")),
        documents_never_accepted=[
            SimpleNamespace(unit=car.unit, evidence_ref=ref.ref_id, received_digest=_digest("7")),
            SimpleNamespace(unit=car.unit, evidence_ref=None, received_digest=_digest("8")),
        ],
    )
    stage = SimpleNamespace(accepted_records=entry("1"), conflicting_uploads=[_digest("2")])
    predicate = SimpleNamespace(units=[SimpleNamespace(stages=[stage])], gaps=gaps)
    found = expected_files([car], cast(Any, predicate))
    assert set(found) == run_store_files(
        [car], cast(Any, SimpleNamespace(statement=SimpleNamespace(predicate=predicate)))
    )
    assert found[_digest("1"), "car.json"] == {Expected.ACCEPTED_RECORD}
    assert found[_digest("2"), "car.json"] == {Expected.CONFLICTING_UPLOAD}
    assert found[_digest("3"), "car.json"] == {Expected.REFUSED_RECORD}
    assert found[_digest("4"), "car.json"] == {Expected.REFUSED_UPLOAD}
    assert found[_digest("5"), "car.json"] == {Expected.RECORD_NOT_CHECKED}
    assert found[_digest("6"), "car.json"] == {Expected.UPLOAD_OVER_BUDGET}
    assert found[_digest("7"), ref.path] == {Expected.DOCUMENT_NEVER_ACCEPTED}
    assert found[ref.digest, ref.path] == {Expected.CITED_FILE}
