"""The limits on the cited files given beside an audit package, and what stops the command and what does not."""

from __future__ import annotations

import errno
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from iltero_schemas.audit_package import cited_file_store_key
from iltero_schemas.models.common.car import CAR

from iltero.assurance.car.audit_package import given_cited, given_folder
from iltero.assurance.car.audit_package.given_cited import BLOCK_BYTES, GivenForRecord
from iltero.assurance.car.audit_package.given_folder import GivenFilesRefusedError, GivenFolder
from iltero.core.exceptions import EvaluatorError, IntegrityError, RecordNotSavedError
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.car.audit_package.packages import SAMPLE_RUN, signed_package
from tests.unit.assurance.car.audit_package.test_given_files import CITED, _check, _given, _hex, _unit


def _car(tmp_path: Path) -> CAR:
    package = signed_package(tmp_path, cited_files=False)
    return CAR.model_validate(json.loads(package.held[f"{package.run_folder}/units/root/car.json"]))


class _Recorder:
    """A given folder that records how much of each file it was asked for, and holds nothing."""

    def __init__(self) -> None:
        self.asked: dict[str, int] = {}

    def read(self, key: str, most: int) -> bytes:
        self.asked[key] = most
        return b""


def _for_record(folder: Any, car: CAR, scratch: Path) -> GivenForRecord:
    return GivenForRecord(folder, car, run_id=SAMPLE_RUN, listed=frozenset(), scratch=scratch)


def test_a_file_is_asked_for_at_the_size_the_record_names_plus_one_byte(tmp_path: Path) -> None:
    car = _car(tmp_path)
    recorder = _Recorder()
    given = _for_record(recorder, car, tmp_path)
    for key in given:
        given[key]
    assert recorder.asked == {
        cited_file_store_key(SAMPLE_RUN, ref.digest, ref.path): ref.size_bytes + 1 for ref in car.evidence_refs
    }


def test_a_file_is_never_asked_for_at_more_than_the_most_a_record_can_hold_plus_one_byte(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    car = _car(tmp_path)
    recorder = _Recorder()
    monkeypatch.setattr(given_cited, "MAX_TOTAL_BYTES", 3)
    given = _for_record(recorder, car, tmp_path)
    for key in given:
        given[key]
    assert set(recorder.asked.values()) == {4}


def test_only_a_miss_in_the_given_folder_is_a_key_error_and_a_key_the_record_does_not_cite_is_a_fault(
    tmp_path: Path,
) -> None:
    car = _car(tmp_path)
    given = _for_record(GivenFolder.open(_given(tmp_path, omit=tuple(CITED))), car, tmp_path)
    with pytest.raises(KeyError):
        given[next(iter(given))]
    with pytest.raises(EvaluatorError):
        given[f"{SAMPLE_RUN}/{'0' * 64}"]


def test_a_copy_is_counted_in_whole_blocks_and_at_least_one_block() -> None:
    assert given_cited._blocks(1) == BLOCK_BYTES
    assert given_cited._blocks(0) == BLOCK_BYTES
    assert given_cited._blocks(BLOCK_BYTES) == BLOCK_BYTES
    assert given_cited._blocks(BLOCK_BYTES + 1) == 2 * BLOCK_BYTES


def test_one_file_cited_at_many_paths_is_charged_for_every_copy_and_the_limit_has_its_own_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    car = _car(tmp_path)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    folder = GivenFolder.open(_given(tmp_path))
    copies = sum(1 for _ in car.evidence_refs)
    monkeypatch.setattr(given_folder, "MAX_GIVEN_FILES_BYTES", BLOCK_BYTES * (copies - 1))
    given = _for_record(folder, car, scratch)
    with pytest.raises(
        GivenFilesRefusedError, match="The copies of the files that the records require from .* come to more bytes"
    ):
        for key in given:
            given[key]


def test_a_free_space_check_counts_whole_blocks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    car = _car(tmp_path)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    folder = GivenFolder.open(_given(tmp_path))
    monkeypatch.setattr(given_cited, "shutil", SimpleNamespace(disk_usage=lambda _path: SimpleNamespace(free=100)))
    given = _for_record(folder, car, scratch)
    with pytest.raises(RecordNotSavedError, match=f"requires {BLOCK_BYTES}"):
        for key in given:
            given[key]


def _fail_with(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    def failing(*args: Any, **kwargs: Any) -> None:
        raise RecordNotSavedError("cannot write /private/scratch/runs/file: a message") from OSError(code, "an error")

    monkeypatch.setattr(given_cited, "write_listed_file", failing)


@pytest.mark.parametrize("code", [errno.ENOSPC, errno.EIO, errno.EROFS, getattr(errno, "EDQUOT", errno.ENOSPC)])
def test_a_disk_error_while_a_copy_is_placed_stops_the_command_with_exit_7(
    code: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    _fail_with(monkeypatch, code)
    exit_code, _, err = _check(tmp_path, monkeypatch, capsys, package, _given(tmp_path))
    assert exit_code == ExitCode.RECORD_NOT_SAVED
    assert str(tmp_path / "scratch") not in err


def test_an_error_that_is_not_a_disk_error_is_a_problem_of_the_record_and_hides_the_scratch_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    _fail_with(monkeypatch, errno.ENAMETOOLONG)
    exit_code, out, _ = _check(tmp_path, monkeypatch, capsys, package, _given(tmp_path), "--format", "json")
    unit = _unit(out)
    assert unit["state"] == "check_did_not_finish"
    assert str(tmp_path / "scratch") not in out
    assert exit_code == ExitCode.INTEGRITY_FAILED


def test_an_integrity_error_that_is_not_a_disk_error_is_a_problem_of_the_record(tmp_path: Path) -> None:
    car = _car(tmp_path)
    scratch = tmp_path / "scratch"
    (scratch / "runs" / SAMPLE_RUN).mkdir(parents=True)
    path = next(iter(CITED))
    (scratch / "runs" / SAMPLE_RUN / path).mkdir(parents=True)
    given = _for_record(GivenFolder.open(_given(tmp_path)), car, scratch)
    with pytest.raises(IntegrityError):
        given[f"{SAMPLE_RUN}/{_hex(CITED[path])}/{path}"]
