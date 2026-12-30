"""The other-record files of an unpacked audit package, as the contract asks for them by path."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from iltero_schemas.audit_package import MAX_OTHER_RECORD_BYTES, OTHER_RECORDS_FOLDER, RUNS_FOLDER

from iltero.assurance.car.audit_package.other_record_files import OtherRecordFiles
from iltero.core.exceptions import InvalidInputError

NAME = f"{RUNS_FOLDER}/run/{OTHER_RECORDS_FOLDER}/root/file.json"


def _held(folder: Path, data: bytes) -> OtherRecordFiles:
    target = folder / NAME
    target.parent.mkdir(parents=True)
    target.write_bytes(data)
    return OtherRecordFiles(folder, frozenset({NAME}))


def test_a_listed_file_is_read_by_its_path_in_the_package(tmp_path: Path) -> None:
    held = _held(tmp_path, b"bytes")
    assert held[NAME] == b"bytes"
    assert NAME in held
    assert list(held) == [NAME]
    assert len(held) == 1


def test_a_path_the_package_does_not_list_is_not_held_even_when_the_folder_has_a_file_there(tmp_path: Path) -> None:
    held = _held(tmp_path, b"bytes")
    (tmp_path / "other.json").write_bytes(b"more")
    assert "other.json" not in held
    with pytest.raises(KeyError):
        held["other.json"]


def test_a_file_larger_than_a_record_is_read_to_one_byte_past_the_most_a_record_holds(tmp_path: Path) -> None:
    held = _held(tmp_path, b" " * (MAX_OTHER_RECORD_BYTES + 100))
    assert len(held[NAME]) == MAX_OTHER_RECORD_BYTES + 1


@pytest.mark.skipif(not hasattr(os, "symlink") or os.name == "nt", reason="needs symbolic links")
def test_a_link_in_place_of_a_listed_file_is_refused(tmp_path: Path) -> None:
    held = _held(tmp_path, b"bytes")
    target = tmp_path / NAME
    target.unlink()
    target.symlink_to(tmp_path / "elsewhere.json")
    (tmp_path / "elsewhere.json").write_bytes(b"x")
    with pytest.raises(InvalidInputError):
        held[NAME]


def test_a_listed_file_that_is_not_an_other_record_file_is_not_held(tmp_path: Path) -> None:
    unit_record = f"{RUNS_FOLDER}/run/units/root/car.json"
    target = tmp_path / unit_record
    target.parent.mkdir(parents=True)
    target.write_bytes(b"record")
    held = OtherRecordFiles(tmp_path, frozenset({unit_record, "run-lists/x.json"}))
    assert unit_record not in held
    assert len(held) == 0
    with pytest.raises(KeyError):
        held[unit_record]
