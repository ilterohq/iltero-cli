"""The files of a given folder as the contract looks for the other accepted records of a unit."""

from __future__ import annotations

from pathlib import Path

import pytest
from iltero_schemas.audit_package import MAX_OTHER_RECORD_BYTES

from iltero.assurance.car.audit_package import given_folder
from iltero.assurance.car.audit_package.given_folder import GivenFolder, GivenRecordFiles
from tests.unit.assurance.car.audit_package.other_records_cases import given_folder as lay_out_folder
from tests.unit.assurance.car.audit_package.other_records_cases import hex_of, stored
from tests.unit.assurance.car.audit_package.packages import SAMPLE_RUN

DIGEST = "sha256:" + "a" * 64


def _files(tmp_path: Path, files: dict[str, bytes]) -> tuple[GivenRecordFiles, GivenFolder]:
    folder = GivenFolder.open(lay_out_folder(tmp_path, files))
    return GivenRecordFiles(folder), folder


def test_a_file_that_is_not_in_the_folder_raises_key_error(tmp_path: Path) -> None:
    files, _ = _files(tmp_path, {})
    with pytest.raises(KeyError):
        files[f"{SAMPLE_RUN}/{hex_of(DIGEST)}"]


def test_a_missing_folder_holds_no_file() -> None:
    files = GivenRecordFiles(None)
    with pytest.raises(KeyError):
        files[f"{SAMPLE_RUN}/{hex_of(DIGEST)}"]
    assert len(files) == 0
    assert list(files) == []


def test_a_file_is_opened_only_when_its_exact_key_is_asked_for(tmp_path: Path) -> None:
    asked, other = stored(b"first"), stored(b"second")
    files, folder = _files(tmp_path, {**asked, **other})
    (name,) = asked
    assert files[f"{SAMPLE_RUN}/{name}"] == b"first"
    assert folder.keys_read == {f"{SAMPLE_RUN}/{name}"}


def test_the_keys_of_the_mapping_are_the_files_the_folder_holds(tmp_path: Path) -> None:
    held = {**stored(b"first"), **stored(b"second")}
    files, _ = _files(tmp_path, held)
    assert sorted(files) == sorted(f"{SAMPLE_RUN}/{name}" for name in held)
    assert len(files) == 2


def test_a_file_is_read_to_one_byte_more_than_the_contract_accepts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(given_folder, "MAX_OTHER_RECORD_BYTES", 10)
    data = b"x" * 100
    files, _ = _files(tmp_path, stored(data))
    (name,) = stored(data)
    assert files[f"{SAMPLE_RUN}/{name}"] == data[:11]


def test_the_read_cap_is_the_contract_s() -> None:
    assert given_folder.MAX_OTHER_RECORD_BYTES == MAX_OTHER_RECORD_BYTES


def test_asking_whether_a_key_is_held_reads_no_file(tmp_path: Path) -> None:
    held = stored(b"first")
    files, folder = _files(tmp_path, held)
    (name,) = held
    assert f"{SAMPLE_RUN}/{name}" in files
    assert f"{SAMPLE_RUN}/{'0' * 64}" not in files
    assert 5 not in files
    assert folder.keys_read == frozenset()
    assert "anything" not in GivenRecordFiles(None)
