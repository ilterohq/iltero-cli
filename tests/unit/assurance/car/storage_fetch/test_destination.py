"""The output folder: new or empty, no links followed, no file replaced."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from iltero_schemas.models.common.fields import CITED_FILE_STORE_KEY_MAX_BYTES, MEMBER_PATH_MAX_BYTES

from iltero.assurance.car.audit_package.given_folder import GivenFolder
from iltero.assurance.car.storage_fetch import destination as destination_module
from iltero.assurance.car.storage_fetch.destination import Destination, check_new_or_empty
from iltero.core.exceptions import IlteroError, RecordNotSavedError, UsageError
from iltero.core.long_paths import long_path
from tests.unit.assurance.car.storage_fetch.readers import wanted


def test_a_new_and_an_empty_folder_are_accepted(tmp_path: Path) -> None:
    check_new_or_empty(tmp_path / "new")
    (tmp_path / "empty").mkdir()
    check_new_or_empty(tmp_path / "empty")
    assert Destination.create(tmp_path / "empty").folder == long_path(tmp_path / "empty", platform=sys.platform)


@pytest.mark.parametrize("kind", ["holds a file", "a file", "a link"])
def test_another_path_is_refused_as_usage(tmp_path: Path, kind: str) -> None:
    out = tmp_path / "out"
    if kind == "holds a file":
        out.mkdir()
        (out / "kept").write_bytes(b"x")
    elif kind == "a file":
        out.write_bytes(b"x")
    else:
        (tmp_path / "real").mkdir()
        out.symlink_to(tmp_path / "real", target_is_directory=True)
    with pytest.raises(UsageError):
        check_new_or_empty(out)


@pytest.mark.parametrize("kind", ["holds a file", "a link"])
def test_the_folder_is_checked_again_when_it_is_created(tmp_path: Path, kind: str) -> None:
    out = tmp_path / "out"
    if kind == "a link":
        (tmp_path / "real").mkdir()
        out.symlink_to(tmp_path / "real", target_is_directory=True)
    else:
        out.mkdir()
        (out / "kept").write_bytes(b"x")
    with pytest.raises(UsageError):
        Destination.create(out)


def test_a_file_of_the_longest_key_is_written_and_read_back_by_the_cited_files_reader(tmp_path: Path) -> None:
    # A path of the longest length the contract allows, in components a file system takes. Windows needs the
    # long-path prefix for it, both to write and to read.
    head = "units/root/plan/"
    longest = head + "a" * (MEMBER_PATH_MAX_BYTES - len(head) - 101) + "/" + "b" * 100
    assert len(longest) == MEMBER_PATH_MAX_BYTES
    file = wanted(b"kept", longest)
    assert len(file.key) == CITED_FILE_STORE_KEY_MAX_BYTES
    Destination.create(tmp_path / "out").write(file.key, b"kept")
    given = GivenFolder.open(tmp_path / "out")
    assert given.keys == (file.key,)
    assert given.read(file.key, 10) == b"kept"


def test_a_link_under_the_folder_is_not_followed(tmp_path: Path) -> None:
    destination = Destination.create(tmp_path / "out")
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "out" / "run").symlink_to(tmp_path / "elsewhere", target_is_directory=True)
    with pytest.raises(RecordNotSavedError):
        destination.write("run/digest/file", b"x")
    assert list((tmp_path / "elsewhere").iterdir()) == []


def test_a_failed_write_leaves_no_partial_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(source: str, target: str) -> None:
        raise OSError(28, "No space left on device")

    destination = Destination.create(tmp_path / "out")
    monkeypatch.setattr("os.link", refuse)
    with pytest.raises(RecordNotSavedError):
        destination.write("run/digest/file", b"x")
    assert list((tmp_path / "out" / "run" / "digest").iterdir()) == []


@pytest.mark.parametrize("step", ["secure_mkdir", "create_new"])
@pytest.mark.parametrize("error", [UsageError, RecordNotSavedError])
def test_a_failed_write_is_named_without_the_long_path_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, step: str, error: type[IlteroError]
) -> None:
    def refuse(*args: object, **kwargs: object) -> None:
        raise error("cannot write \\\\?\\C:\\out\\file")

    destination = Destination.create(tmp_path / "out")
    monkeypatch.setattr(destination_module, step, refuse)
    with pytest.raises(RecordNotSavedError) as caught:
        destination.write("run/digest/file", b"x")
    assert caught.value.message == "cannot write C:\\out\\file"
