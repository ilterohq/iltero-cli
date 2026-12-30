"""What verify and the readers say of the evaluation files a record cites, and of a register that repeats a path."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from iltero_schemas.models.common.register_order import REGISTER_REPEATS_A_PATH
from iltero_schemas.models.iac.runtime_resolution_files import RUNTIME_FILE_REF_ID_FOLDERS
from iltero_schemas.vectors.vector_reports import vector_reader_signing_keys_file
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys

from iltero.assurance.car.loaded_record import Problem, load_record
from iltero.assurance.car.record_package import (
    MANIFEST_FILE,
    read_record,
    record_package_name,
    refuse_a_repeated_path,
    write_record_package,
)
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.core.exceptions import InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.unit.assurance.car.conftest import sample_record_folder

RECORD = "iac/tracked_run_runtime_check.json"


@pytest.fixture(autouse=True)
def _vector_trust(monkeypatch: pytest.MonkeyPatch) -> None:
    trusted = vector_reader_signing_keys_file(run_statement_vector_keys())
    trust_keys(monkeypatch, trusted.keys)


def _evaluation_file(unit: Path) -> Path:
    return next(unit.rglob("evaluations/001.json"))


def test_an_evaluation_file_of_another_size_than_the_register_gives_is_a_problem_before_it_is_read(
    tmp_path: Path,
) -> None:
    unit = sample_record_folder(RECORD, tmp_path).parent
    file = _evaluation_file(unit)
    file.write_bytes(file.read_bytes() + b" ")
    report = verify_record(
        load_record(unit / "car.json"),
        signing_keys_source(),
        None,
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    where = "units/database/runtime/evaluations/001.json"
    assert Problem(where, "does not match the size the record gives it") in report.problems
    assert not report.not_decided
    assert report.exit_code is ExitCode.INTEGRITY_FAILED


def test_an_evaluation_file_of_the_size_the_register_gives_and_other_bytes_fails_the_contract_s_digest_check(
    tmp_path: Path,
) -> None:
    unit = sample_record_folder(RECORD, tmp_path).parent
    file = _evaluation_file(unit)
    data = file.read_bytes()
    file.write_bytes(data.replace(data[10:11], b"~" if data[10:11] != b"~" else b"!", 1))
    report = verify_record(
        load_record(unit / "car.json"),
        signing_keys_source(),
        None,
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    assert not report.not_decided
    assert report.problems != ()
    assert report.exit_code is ExitCode.INTEGRITY_FAILED


def _package(tmp_path: Path) -> Path:
    path = sample_record_folder(RECORD, tmp_path / "folder")
    car, _ = read_record(path)
    return write_record_package(
        car, source_root=path.parent, dest=tmp_path.resolve() / "out" / record_package_name(car)
    ).directory


def test_a_record_package_without_an_evaluation_file_fails_its_integrity_checks_and_is_not_undecided(
    tmp_path: Path,
) -> None:
    """A package lists every file in its manifest, so a file the manifest names that is gone is a broken package."""
    directory = _package(tmp_path)
    manifest = json.loads((directory / MANIFEST_FILE).read_bytes())["files"]
    car, _ = read_record(sample_record_folder(RECORD, tmp_path / "again"))
    digest = next(ref.digest for ref in car.evidence_refs if "/evaluations/" in ref.path)
    (directory / next(name for name, each in manifest.items() if each == digest)).unlink()
    report = verify_record(
        load_record(directory), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert not report.not_decided
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    assert any(
        "the manifest names this file and it cannot be read here" in problem.message for problem in report.problems
    )


def _repeating_a_path(tmp_path: Path) -> Path:
    unit = sample_record_folder(RECORD, tmp_path).parent
    document = json.loads((unit / "car.json").read_bytes())
    refs = document["evidence_refs"]
    first = refs[0]
    refs.insert(1, {**first, "ref_id": first["ref_id"] + "-again"})
    (unit / "car.json").write_text(json.dumps(document), encoding="utf-8")
    return unit


def test_a_record_that_lists_one_path_twice_is_refused_by_read_record_with_exit_five(tmp_path: Path) -> None:
    unit = _repeating_a_path(tmp_path)
    with pytest.raises(InvalidInputError, match=REGISTER_REPEATS_A_PATH):
        read_record(unit / "car.json")


def test_a_record_that_lists_one_path_twice_is_refused_by_verify_with_exit_five(tmp_path: Path) -> None:
    unit = _repeating_a_path(tmp_path)
    with pytest.raises(InvalidInputError, match=REGISTER_REPEATS_A_PATH):
        load_record(unit / "car.json")


def test_a_record_package_s_own_record_listing_one_path_twice_with_the_same_digest_is_not_refused(
    tmp_path: Path,
) -> None:
    """A record taken from a record package cites the package's paths, where two entries may name one file."""
    directory = _package(tmp_path)
    document = json.loads((directory / "car.json").read_bytes())
    refs = document["evidence_refs"]
    first = next(ref for ref in refs if not ref["ref_id"].startswith(RUNTIME_FILE_REF_ID_FOLDERS))
    refs.insert(refs.index(first) + 1, {**first, "ref_id": first["ref_id"] + "-again"})
    (directory / "car.json").write_text(json.dumps(document), encoding="utf-8")
    repeated = load_record(directory / "car.json").car
    assert [ref.path for ref in repeated.evidence_refs].count(first["path"]) == 2
    refuse_a_repeated_path(directory / "car.json", repeated)
