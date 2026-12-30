"""The files to fetch from a record or an audit package, and the inputs refused before any key is worked out."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.car import CAR
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.audit_package.read import AuditPackageRefusedError
from iltero.assurance.car.storage_fetch import inputs as inputs_module
from iltero.assurance.car.storage_fetch.expected import Expected
from iltero.assurance.car.storage_fetch.inputs import FetchInput, from_package, from_record
from iltero.core.exceptions import IntegrityError, InvalidInputError
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.car.audit_package.packages import (
    RECORD,
    record_with_a_wrong_verdict,
    signed_package,
    throwaway_keys,
    trust_these_keys,
)

_VECTOR: dict[str, Any] = json.loads((Path(str(VECTORS)) / "records" / RECORD).read_text(encoding="utf-8"))
_RUN = _VECTOR["run"]["id"]


def _record_file(folder: Path, data: bytes) -> Path:
    path = folder / "car.json"
    path.write_bytes(data)
    return path


def _package(tmp_path: Path, path: Path, *, unsigned: bool = False) -> FetchInput:
    return from_package(
        path,
        signing_keys_source(),
        unsigned=unsigned,
        scratch_dir=tmp_path / "scratch",
        allow_scratch_in_working_tree=False,
    )


@pytest.fixture(autouse=True)
def _trusted(monkeypatch: pytest.MonkeyPatch) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())


def test_a_record_gives_its_cited_files_and_itself(tmp_path: Path) -> None:
    data = canonical_bytes(_VECTOR)
    wanted = from_record(_record_file(tmp_path, data))
    car = CAR.model_validate(_VECTOR)
    expected = {f"{_RUN}/{ref.digest.removeprefix('sha256:')}/{ref.path}" for ref in car.evidence_refs}
    expected.add(f"{_RUN}/{digest(data).removeprefix('sha256:')}/car.json")
    assert {file.key for file in wanted.files} == expected
    assert (wanted.runs, wanted.signed, wanted.signer, wanted.digest) == ((), None, None, digest(data))
    own = {file.key: file.expected_as for file in wanted.files}
    assert own.pop(f"{_RUN}/{digest(data).removeprefix('sha256:')}/car.json") == {Expected.GIVEN_RECORD}
    assert set(own.values()) == {frozenset({Expected.CITED_FILE})}


def test_a_record_that_fails_its_integrity_checks_is_refused(tmp_path: Path) -> None:
    with pytest.raises(IntegrityError):
        from_record(_record_file(tmp_path, record_with_a_wrong_verdict()))


def test_a_record_not_written_as_the_bytes_it_holds_is_refused(tmp_path: Path) -> None:
    with pytest.raises(IntegrityError, match="not the standard \\(canonical\\) encoding"):
        from_record(_record_file(tmp_path, json.dumps(_VECTOR, indent=2).encode()))


def test_a_file_that_is_not_a_record_is_refused(tmp_path: Path) -> None:
    with pytest.raises(InvalidInputError):
        from_record(_record_file(tmp_path, b"{}"))


@pytest.mark.parametrize("cited_files", [False, True])
def test_a_package_gives_what_its_run_is_expected_to_hold(tmp_path: Path, cited_files: bool) -> None:
    package = signed_package(tmp_path, cited_files=cited_files)
    wanted = _package(tmp_path, package.archive)
    keys = {file.key for file in wanted.files}
    car = CAR.model_validate(_VECTOR)
    for path, data in kept_files_of(RECORD).items():
        assert f"{_RUN}/{digest(data).removeprefix('sha256:')}/{path}" in keys
    # Every record the run statement names is kept as car.json, the unit's own record among them.
    assert f"{_RUN}/{digest(canonical_bytes(_VECTOR)).removeprefix('sha256:')}/car.json" in keys
    assert len(wanted.files) >= len({ref.path for ref in car.evidence_refs}) + 1
    assert [(run.run_id, run.storage.state is not None) for run in wanted.runs] == [(_RUN, True)]
    assert all(file.expected_as for file in wanted.files)
    assert wanted.signed is True and wanted.signer is not None


@pytest.mark.parametrize(
    "changes",
    [
        {"without_statement": True},
        {"run_statement": b"{}"},
        {"record_bytes": record_with_a_wrong_verdict()},
        {"changed_cited_file": next(iter(kept_files_of(RECORD)))},
    ],
    ids=["no statement", "statement does not verify", "record changed", "cited file changed"],
)
def test_a_package_whose_run_does_not_hold_is_refused(tmp_path: Path, changes: dict[str, Any]) -> None:
    package = signed_package(tmp_path, **changes)
    with pytest.raises(IntegrityError, match="nothing was fetched"):
        _package(tmp_path, package.archive)


def test_a_package_read_as_the_wrong_kind_is_refused(tmp_path: Path) -> None:
    package = signed_package(tmp_path)
    with pytest.raises(AuditPackageRefusedError):
        _package(tmp_path, package.archive, unsigned=True)


def test_a_file_the_contract_expects_with_no_known_reason_fails_loudly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(inputs_module, "expected_files", lambda cars, predicate: {})
    with pytest.raises(KeyError):
        _package(tmp_path, signed_package(tmp_path).archive)
