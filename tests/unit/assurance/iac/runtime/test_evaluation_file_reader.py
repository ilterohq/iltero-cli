"""How the CLI reads the evaluation and resolution files a runtime check's record cites."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from iltero_schemas.models.iac.runtime_evaluation_files import (
    EVALUATION_FILE_LIMITS,
    EVALUATION_FILE_REF_ID_FOLDER,
)
from iltero_schemas.models.iac.runtime_resolution_files import RESOLUTION_FILE_LIMITS, RESOLUTION_FILE_REF_ID_FOLDER

from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.iac.runtime import kept_files as module
from iltero.assurance.iac.runtime.kept_files import CitedRuntimeFiles, numbered_file_bytes
from iltero.core.exceptions import IntegrityError, InvalidInputError
from tests.unit.assurance.car.conftest import sample_record_folder

RECORD = "iac/tracked_run_runtime_check.json"
NOT_ON_WINDOWS = pytest.mark.skipif(sys.platform == "win32", reason="the system calls are not those of Windows")


def _record(tmp_path: Path) -> Record:
    return load_record(sample_record_folder(RECORD, tmp_path / "folder"))


# The kinds of numbered file a runtime check cites: the folder of the name its register gives them, and the kind as the
# messages say it.
KINDS = pytest.mark.parametrize(
    ("folder", "kind"),
    [(EVALUATION_FILE_REF_ID_FOLDER, "evaluation"), (RESOLUTION_FILE_REF_ID_FOLDER, "resolution")],
)
_LIMITS = {"evaluation": EVALUATION_FILE_LIMITS, "resolution": RESOLUTION_FILE_LIMITS}


def _cited(record: Record, folder: str, kind: str) -> CitedRuntimeFiles:
    return CitedRuntimeFiles(record, folder, kind, _LIMITS[kind])


def _first(record: Record, folder: str) -> tuple[str, str]:
    """The digest and the path of the first file of a kind the record cites."""
    ref = next(ref for ref in record.car.evidence_refs if ref.ref_id.startswith(folder))
    return ref.digest, ref.path


@KINDS
def test_a_file_that_is_not_there_is_not_given(folder: str, kind: str, tmp_path: Path) -> None:
    record = _record(tmp_path)
    digest, path = _first(record, folder)
    (record.root / path).unlink()
    with pytest.raises(KeyError):
        _cited(record, folder, kind)[digest]


def test_a_file_in_a_folder_that_is_not_there_is_not_given(tmp_path: Path) -> None:
    assert_missing = pytest.raises(KeyError)
    with assert_missing:
        numbered_file_bytes(tmp_path, "nothing/001.json", 10)


@NOT_ON_WINDOWS
@pytest.mark.skipif(sys.platform != "win32" and os.geteuid() == 0, reason="a superuser can open any file")
def test_a_file_that_cannot_be_opened_stops_the_command_with_exit_five_naming_the_reason_once(tmp_path: Path) -> None:
    target = tmp_path / "001.json"
    target.write_bytes(b"{}")
    target.chmod(0)
    try:
        with pytest.raises(InvalidInputError) as refused:
            numbered_file_bytes(tmp_path, "001.json", 10)
    finally:
        target.chmod(0o600)
    message = refused.value.message
    assert message.startswith("The CLI cannot open ") and message.endswith(". The record was not verified.")
    assert message.count("cannot open") == 1


def test_a_file_that_cannot_be_read_stops_the_command_with_exit_five(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "001.json").write_bytes(b"{}")

    class Unreadable:
        def __enter__(self) -> Unreadable:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def read(self, limit: int) -> bytes:
            raise OSError(5, "Input/output error")

    monkeypatch.setattr(module, "open_ro", lambda path: Unreadable())
    with pytest.raises(
        InvalidInputError, match=r"cannot read .*001\.json: Input/output error\. The record was not verified"
    ):
        numbered_file_bytes(tmp_path, "001.json", 10)


@NOT_ON_WINDOWS
def test_a_file_that_cannot_be_looked_at_stops_the_command_with_exit_five(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "001.json").write_bytes(b"{}")

    def refuse(target: object) -> os.stat_result:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(module.os, "lstat", refuse)
    with pytest.raises(InvalidInputError, match="cannot open .*The record was not verified"):
        numbered_file_bytes(tmp_path, "001.json", 10)


@NOT_ON_WINDOWS
def test_a_link_gives_no_bytes_and_is_not_followed(tmp_path: Path) -> None:
    (tmp_path / "real.json").write_bytes(b"{}")
    (tmp_path / "001.json").symlink_to(tmp_path / "real.json")
    assert numbered_file_bytes(tmp_path, "001.json", 10) == b""


@NOT_ON_WINDOWS
def test_a_link_on_the_way_gives_no_bytes(tmp_path: Path) -> None:
    (tmp_path / "real").mkdir()
    (tmp_path / "real" / "001.json").write_bytes(b"{}")
    (tmp_path / "linked").symlink_to(tmp_path / "real")
    assert numbered_file_bytes(tmp_path, "linked/001.json", 10) == b""


def test_a_folder_gives_no_bytes(tmp_path: Path) -> None:
    (tmp_path / "001.json").mkdir()
    assert numbered_file_bytes(tmp_path, "001.json", 10) == b""


def test_a_file_longer_than_asked_is_read_one_byte_past_the_limit_only(tmp_path: Path) -> None:
    (tmp_path / "001.json").write_bytes(b"x" * 100)
    assert numbered_file_bytes(tmp_path, "001.json", 11) == b"x" * 11


@KINDS
def test_the_read_never_asks_for_more_than_the_largest_evaluation_file_and_one_byte(
    folder: str, kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = _record(tmp_path)
    digest, _ = _first(record, folder)
    asked: list[int] = []
    monkeypatch.setattr(module, "numbered_file_bytes", lambda root, name, limit: asked.append(limit) or b"")
    ref = next(ref for ref in record.car.evidence_refs if ref.digest == digest)
    cited = _cited(record, folder, kind)
    cited[digest]
    assert asked == [min(ref.size_bytes, _LIMITS[kind].bytes_per_file) + 1]


@KINDS
def test_nothing_is_opened_until_a_file_is_asked_for(
    folder: str, kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = _record(tmp_path)
    opened: list[str] = []
    monkeypatch.setattr(module, "numbered_file_bytes", lambda root, name, limit: opened.append(name) or b"")
    cited = _cited(record, folder, kind)
    assert len(cited) == len(list(cited)) > 0
    assert opened == []


@KINDS
def test_a_file_that_changes_under_the_reader_is_an_integrity_failure(folder: str, kind: str, tmp_path: Path) -> None:
    record = _record(tmp_path)
    digest, path = _first(record, folder)
    cited = _cited(record, folder, kind)
    first = cited[digest]
    (record.root / path).write_bytes(first + b" ")
    with pytest.raises(IntegrityError, match=f"One of the {kind} files changed while the CLI read it"):
        cited[digest]


@KINDS
def test_a_file_that_appears_after_it_was_found_missing_is_an_integrity_failure(
    folder: str, kind: str, tmp_path: Path
) -> None:
    record = _record(tmp_path)
    digest, path = _first(record, folder)
    kept = (record.root / path).read_bytes()
    (record.root / path).unlink()
    cited = _cited(record, folder, kind)
    with pytest.raises(KeyError):
        cited[digest]
    (record.root / path).write_bytes(kept)
    with pytest.raises(IntegrityError, match="changed while the CLI read it"):
        cited[digest]
