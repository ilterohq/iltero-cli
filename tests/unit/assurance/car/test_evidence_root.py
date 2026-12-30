"""Where a record's cited files are read from: the run folder when the run's own file is there, else the record's own
folder."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.statement import RUN_STATEMENT_FILE_NAME
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.loaded_record import load_record, record_in_run_folder
from iltero.assurance.run.layout import RUN_FILE
from iltero.core.exceptions import IntegrityError, InvalidInputError
from tests.unit.assurance.car.conftest import write_kept_files

RECORD = "iac/tracked_run_deployed.json"


def _run_folder(tmp_path: Path) -> tuple[Path, Path]:
    """A run folder holding the sample record at ``units/root/car.json`` and every file it cites."""
    run = tmp_path / "run"
    write_kept_files(run, kept_files_of(RECORD))
    document = json.loads((Path(str(VECTORS)) / "records" / RECORD).read_text(encoding="utf-8"))
    car_file = run / "units" / "root" / "car.json"
    car_file.write_bytes(canonical_bytes(document))
    return run, car_file


def test_the_run_folder_is_the_root_when_it_holds_the_runs_own_file(tmp_path: Path) -> None:
    run, car_file = _run_folder(tmp_path)
    (run / RUN_FILE).write_bytes(b"{}")
    assert load_record(car_file).root == run


def test_the_unit_folder_is_the_root_when_neither_file_is_in_the_run_folder(tmp_path: Path) -> None:
    run, car_file = _run_folder(tmp_path)
    assert load_record(car_file).root == car_file.parent


def test_the_run_folder_is_the_root_when_it_holds_a_run_statement(tmp_path: Path) -> None:
    run, car_file = _run_folder(tmp_path)
    (run / RUN_STATEMENT_FILE_NAME).write_bytes(b"{}")
    assert load_record(car_file).root == run


def test_the_run_folder_is_the_root_when_it_holds_both_files(tmp_path: Path) -> None:
    run, car_file = _run_folder(tmp_path)
    (run / RUN_FILE).write_bytes(b"{}")
    (run / RUN_STATEMENT_FILE_NAME).write_bytes(b"{}")
    assert load_record(car_file).root == run


@pytest.mark.skipif(sys.platform == "win32", reason="needs symbolic links")
def test_a_run_statement_that_is_a_link_does_not_move_the_root(tmp_path: Path) -> None:
    run, car_file = _run_folder(tmp_path)
    target = tmp_path / "elsewhere.json"
    target.write_bytes(b"{}")
    os.symlink(target, run / RUN_STATEMENT_FILE_NAME)
    assert load_record(car_file).root == car_file.parent


def test_a_record_in_a_folder_not_named_by_its_unit_keeps_its_own_folder_as_root(tmp_path: Path) -> None:
    run, car_file = _run_folder(tmp_path)
    (run / RUN_STATEMENT_FILE_NAME).write_bytes(b"{}")
    other = run / "units" / "another"
    other.mkdir()
    moved = other / "car.json"
    moved.write_bytes(car_file.read_bytes())
    assert load_record(moved).root == other


def test_a_record_in_a_run_folder_is_read_with_the_run_folder_as_its_root_and_no_manifest(tmp_path: Path) -> None:
    run, car_file = _run_folder(tmp_path)
    record = record_in_run_folder(car_file, run)
    assert (record.root, record.source, record.manifest, record.unpackaged_paths) == (run, car_file, None, None)


def test_a_record_in_a_run_folder_that_fails_its_integrity_checks_is_refused(tmp_path: Path) -> None:
    run, car_file = _run_folder(tmp_path)
    document = json.loads(car_file.read_text(encoding="utf-8"))
    document["coverage"] = {"changed": True}
    car_file.write_bytes(canonical_bytes(document))
    with pytest.raises((IntegrityError, InvalidInputError)):
        record_in_run_folder(car_file, run)
