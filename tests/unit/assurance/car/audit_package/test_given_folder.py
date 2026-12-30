"""The folder of cited files given beside an audit package: what the CLI accepts, refuses and reads from it."""

from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path

import pytest
from iltero_schemas.models.common.fields import MAX_PATH_COMPONENTS

from iltero.assurance.car.audit_package import given_folder
from iltero.assurance.car.audit_package.given_folder import GivenFilesRefusedError, GivenFolder, refuse_overlap
from iltero.core.exceptions import UsageError
from iltero.core.exit_codes import ExitCode

RUN = "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43"
CONTENT = b"the bytes of a cited file"
HEX = hashlib.sha256(CONTENT).hexdigest()
PATH = "plan/report.json"
KEY = f"{RUN}/{HEX}/{PATH}"


def _folder(tmp_path: Path, name: str = "given") -> Path:
    folder = tmp_path / name
    _file(folder).parent.mkdir(parents=True)
    _file(folder).write_bytes(CONTENT)
    return folder


def _file(folder: Path) -> Path:
    """Where the sample file lies below ``folder``: in its run folder, its digest folder and its path."""
    return folder / RUN / HEX / PATH


def _link(target: Path, link: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=target.is_dir())
    except OSError:
        pytest.skip("this system does not allow a link to be made")


def test_a_file_the_folder_does_not_hold_is_a_key_error(tmp_path: Path) -> None:
    folder = GivenFolder.open(_folder(tmp_path))
    with pytest.raises(KeyError):
        folder.read(f"{RUN}/{'0' * 64}", 10)


def test_a_file_is_read_by_its_key(tmp_path: Path) -> None:
    assert GivenFolder.open(_folder(tmp_path)).read(KEY, 1000) == CONTENT


def test_a_folder_that_is_a_link_is_refused_with_exit_5(tmp_path: Path) -> None:
    _link(_folder(tmp_path), tmp_path / "link")
    with pytest.raises(GivenFilesRefusedError) as raised:
        GivenFolder.open(tmp_path / "link")
    assert raised.value.code is ExitCode.INVALID_INPUT


def test_a_file_that_is_a_link_is_refused(tmp_path: Path) -> None:
    folder = _folder(tmp_path)
    (tmp_path / "elsewhere").write_bytes(b"x")
    _link(tmp_path / "elsewhere", folder / RUN / HEX / "linked.txt")
    with pytest.raises(GivenFilesRefusedError):
        GivenFolder.open(folder)


def test_a_run_folder_that_is_a_link_is_refused(tmp_path: Path) -> None:
    folder = _folder(tmp_path)
    (tmp_path / "elsewhere").mkdir()
    _link(tmp_path / "elsewhere", folder / "1b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43")
    with pytest.raises(GivenFilesRefusedError):
        GivenFolder.open(folder)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="this system has no named pipes")
def test_a_file_that_is_not_a_regular_file_is_refused(tmp_path: Path) -> None:
    folder = _folder(tmp_path)
    os.mkfifo(folder / RUN / HEX / "pipe")
    with pytest.raises(GivenFilesRefusedError):
        GivenFolder.open(folder)


def test_a_folder_deeper_than_a_cited_path_can_be_is_refused(tmp_path: Path) -> None:
    folder = _folder(tmp_path)
    deep = folder / RUN / HEX
    for part in range(MAX_PATH_COMPONENTS):
        deep /= f"d{part}"
    deep.mkdir(parents=True)
    with pytest.raises(GivenFilesRefusedError, match="deeper"):
        GivenFolder.open(folder)


def test_a_folder_as_deep_as_the_longest_cited_path_is_listed(tmp_path: Path) -> None:
    folder = _folder(tmp_path)
    deep = folder / RUN / HEX
    for part in range(MAX_PATH_COMPONENTS - 1):
        deep /= f"d{part}"
    deep.mkdir(parents=True)
    (deep / "file").write_bytes(b"x")
    assert GivenFolder.open(folder).holds(f"{RUN}/{HEX}/{'/'.join(deep.relative_to(folder / RUN / HEX).parts)}/file")


def test_more_files_than_the_contract_allows_are_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = _folder(tmp_path)
    monkeypatch.setattr(given_folder, "MAX_GIVEN_FILES", 2)
    (folder / RUN / HEX / "plan" / "second.json").write_bytes(b"x")
    GivenFolder.open(folder)
    (folder / RUN / HEX / "plan" / "third.json").write_bytes(b"x")
    with pytest.raises(GivenFilesRefusedError, match="more files"):
        GivenFolder.open(folder)


def test_folders_do_not_count_against_the_limit_of_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = _folder(tmp_path)
    monkeypatch.setattr(given_folder, "MAX_GIVEN_FILES", 1)
    for number in range(5):
        (folder / RUN / HEX / f"folder{number}").mkdir()
    assert GivenFolder.open(folder).holds(KEY)


def test_more_folders_than_the_folder_limit_are_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = _folder(tmp_path)
    # The folders are the run folder, the digest folder and the folder of the path.
    monkeypatch.setattr(given_folder, "MOST_GIVEN_FOLDERS", 3)
    GivenFolder.open(folder)
    (folder / "another").mkdir()
    with pytest.raises(GivenFilesRefusedError, match="folder limit"):
        GivenFolder.open(folder)


def test_the_folder_limit_is_looser_than_one_digest_folder_and_path_folders_for_each_file() -> None:
    assert given_folder.MOST_GIVEN_FOLDERS >= given_folder.MAX_GIVEN_FILES * (1 + MAX_PATH_COMPONENTS)


def test_one_content_cited_at_two_paths_is_found_only_at_each_path_s_own_key(tmp_path: Path) -> None:
    folder = _folder(tmp_path)
    (folder / RUN / HEX / "plan" / "copy.json").write_bytes(CONTENT)
    listed = GivenFolder.open(folder)
    assert listed.holds(KEY) and listed.holds(f"{RUN}/{HEX}/plan/copy.json")
    assert listed.read(KEY, 100) == listed.read(f"{RUN}/{HEX}/plan/copy.json", 100) == CONTENT
    assert not listed.holds(f"{RUN}/{HEX}/plan/third.json")


def test_a_read_stops_one_byte_past_the_most_it_was_asked_for(tmp_path: Path) -> None:
    assert GivenFolder.open(_folder(tmp_path)).read(KEY, 4) == CONTENT[:4]


def test_the_bytes_read_never_pass_the_total_the_contract_allows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = GivenFolder.open(_folder(tmp_path))
    monkeypatch.setattr(given_folder, "MAX_GIVEN_FILES_BYTES", len(CONTENT) - 1)
    with pytest.raises(GivenFilesRefusedError, match="A file counts each time the CLI reads it"):
        folder.read(KEY, 1000)


def test_every_read_of_a_file_is_charged_to_the_total_also_a_file_read_before(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = GivenFolder.open(_folder(tmp_path))
    monkeypatch.setattr(given_folder, "MAX_GIVEN_FILES_BYTES", len(CONTENT))
    assert folder.read(KEY, 1000) == CONTENT
    with pytest.raises(GivenFilesRefusedError, match="A file counts each time the CLI reads it"):
        folder.read(KEY, 1000)


def test_a_read_never_goes_past_the_size_the_listing_found_and_one_byte(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = GivenFolder.open(_folder(tmp_path))
    asked: list[int] = []

    class Handle(io.FileIO):
        def read(self, size: int | None = -1, /) -> bytes:
            asked.append(-1 if size is None else size)
            return super().read(size)

    monkeypatch.setattr(given_folder.os, "fdopen", Handle)
    assert folder.read(KEY, 10**9) == CONTENT
    assert asked == [len(CONTENT) + 1]


def test_the_keys_read_are_the_files_compared_with_a_record(tmp_path: Path) -> None:
    folder = GivenFolder.open(_folder(tmp_path))
    assert folder.keys_read == frozenset()
    folder.read(KEY, 10)
    assert folder.keys_read == frozenset({KEY})


def test_the_copies_written_never_pass_the_total_the_contract_allows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = GivenFolder.open(_folder(tmp_path))
    monkeypatch.setattr(given_folder, "MAX_GIVEN_FILES_BYTES", 10)
    folder.charge_copy(10)
    with pytest.raises(GivenFilesRefusedError, match="copies of the files"):
        folder.charge_copy(1)


def test_a_path_that_differs_only_in_case_is_not_the_key(tmp_path: Path) -> None:
    folder = tmp_path / "given"
    (folder / RUN / HEX / "plan").mkdir(parents=True)
    (folder / RUN / HEX / "plan" / "Report.json").write_bytes(CONTENT)
    listed = GivenFolder.open(folder)
    assert listed.holds(f"{RUN}/{HEX}/plan/Report.json")
    with pytest.raises(KeyError):
        listed.read(KEY, 100)


def test_a_digest_folder_in_upper_case_is_not_the_key(tmp_path: Path) -> None:
    folder = tmp_path / "given"
    (folder / RUN / HEX.upper()).mkdir(parents=True)
    (folder / RUN / HEX.upper() / "x").write_bytes(CONTENT)
    listed = GivenFolder.open(folder)
    assert f"{RUN}/{HEX.upper()}/x" in listed.names
    for key in (f"{RUN}/{HEX.upper()}/x", f"{RUN}/{HEX}/x"):
        with pytest.raises(KeyError):
            listed.read(key, 100)


def test_a_file_that_changed_after_the_listing_is_refused_and_never_taken_as_not_given(tmp_path: Path) -> None:
    folder = _folder(tmp_path)
    listed = GivenFolder.open(folder)
    _file(folder).write_bytes(CONTENT + b" and more")
    with pytest.raises(GivenFilesRefusedError):
        listed.read(KEY, 1000)


def test_a_file_that_was_removed_after_the_listing_is_refused(tmp_path: Path) -> None:
    folder = _folder(tmp_path)
    listed = GivenFolder.open(folder)
    _file(folder).unlink()
    with pytest.raises(GivenFilesRefusedError):
        listed.read(KEY, 1000)


def test_every_regular_file_counts_as_given_and_only_store_names_can_be_read(tmp_path: Path) -> None:
    folder = _folder(tmp_path)
    (folder / "notes.txt").write_bytes(b"x")
    (folder / RUN / "not-a-digest").write_bytes(b"x")
    (folder / "not-a-run" / HEX).mkdir(parents=True)
    (folder / "not-a-run" / HEX / "x").write_bytes(b"x")
    listed = GivenFolder.open(folder)
    assert listed.names == tuple(sorted([f"{RUN}/not-a-digest", KEY, f"not-a-run/{HEX}/x", "notes.txt"]))
    for key in (f"{RUN}/not-a-digest", f"not-a-run/{HEX}/x", "notes.txt"):
        with pytest.raises(KeyError):
            listed.read(key, 100)


def test_a_file_under_the_right_digest_at_another_path_is_not_the_file_asked_for(tmp_path: Path) -> None:
    listed = GivenFolder.open(_folder(tmp_path))
    assert not listed.holds(f"{RUN}/{HEX}/plan/other.json")
    with pytest.raises(KeyError):
        listed.read(f"{RUN}/{HEX}/plan/other.json", 100)


def test_a_file_in_a_flat_layout_is_listed_and_never_found(tmp_path: Path) -> None:
    folder = _folder(tmp_path)
    (folder / RUN / HEX.replace("0", "1", 1)).write_bytes(CONTENT)
    listed = GivenFolder.open(folder)
    assert not listed.holds(f"{RUN}/{HEX.replace('0', '1', 1)}")
    assert f"{RUN}/{HEX.replace('0', '1', 1)}" in listed.names


def test_a_folder_of_the_path_replaced_after_the_listing_by_a_link_is_refused(tmp_path: Path) -> None:
    folder = _folder(tmp_path)
    listed = GivenFolder.open(folder)
    elsewhere = tmp_path / "elsewhere"
    (folder / RUN / HEX / "plan").rename(elsewhere)
    _link(elsewhere, folder / RUN / HEX / "plan")
    with pytest.raises(GivenFilesRefusedError):
        listed.read(KEY, 1000)


def test_a_folder_that_is_not_a_folder_is_refused(tmp_path: Path) -> None:
    (tmp_path / "file").write_bytes(b"x")
    with pytest.raises(GivenFilesRefusedError):
        GivenFolder.open(tmp_path / "file")


def test_a_folder_that_holds_the_scratch_folder_or_is_held_by_it_is_a_usage_error(tmp_path: Path) -> None:
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    for folder in (tmp_path, scratch, scratch / "inside"):
        with pytest.raises(UsageError) as raised:
            refuse_overlap(folder, scratch)
        assert raised.value.code is ExitCode.USAGE_ERROR
    refuse_overlap(tmp_path / "given", scratch)


def test_a_file_replaced_after_the_listing_by_a_file_of_the_same_size_is_refused(tmp_path: Path) -> None:
    folder = _folder(tmp_path)
    listed = GivenFolder.open(folder)
    other = tmp_path / "other"
    other.write_bytes(b"x" * len(CONTENT))
    os.replace(other, _file(folder))
    with pytest.raises(GivenFilesRefusedError):
        listed.read(KEY, 1000)


def test_a_file_replaced_after_the_listing_by_a_link_is_refused(tmp_path: Path) -> None:
    folder = _folder(tmp_path)
    listed = GivenFolder.open(folder)
    _file(folder).unlink()
    (tmp_path / "elsewhere").write_bytes(CONTENT)
    _link(tmp_path / "elsewhere", _file(folder))
    with pytest.raises(GivenFilesRefusedError):
        listed.read(KEY, 1000)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="this system has no named pipes")
def test_a_file_replaced_after_the_listing_by_a_named_pipe_is_refused(tmp_path: Path) -> None:
    folder = _folder(tmp_path)
    listed = GivenFolder.open(folder)
    _file(folder).unlink()
    os.mkfifo(_file(folder))
    with pytest.raises(GivenFilesRefusedError):
        listed.read(KEY, 1000)


def test_a_file_replaced_by_a_link_is_refused_before_it_is_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = _folder(tmp_path)
    listed = GivenFolder.open(folder)
    target = tmp_path / "target"
    _file(folder).rename(target)
    _link(target, _file(folder))

    def never(*args: object, **kwargs: object) -> int:
        raise AssertionError("the link was opened")

    monkeypatch.setattr(given_folder.os, "open", never)
    with pytest.raises(GivenFilesRefusedError):
        listed.read(KEY, 1000)


def test_a_run_folder_replaced_after_the_listing_by_a_link_is_refused(tmp_path: Path) -> None:
    folder = _folder(tmp_path)
    listed = GivenFolder.open(folder)
    elsewhere = tmp_path / "elsewhere"
    (folder / RUN).rename(elsewhere)
    _link(elsewhere, folder / RUN)
    with pytest.raises(GivenFilesRefusedError):
        listed.read(KEY, 1000)
