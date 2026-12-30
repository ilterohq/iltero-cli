"""Writing the files an audit package lists: a plain, relative name, one new private file for each."""

from __future__ import annotations

import hashlib
import io
import os
import re
import stat
import sys
import tarfile
from pathlib import Path

import pytest

from iltero.core.archive import ExtractionCaps, extract_program, extract_verified, write_listed_file, write_new_file
from iltero.core.exceptions import IntegrityError, RecordNotSavedError

# The names a listed path may hold: letters, digits and ``. _ @ -``.
COMPONENT = re.compile(r"[A-Za-z0-9._@-]{1,255}")
posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")


@pytest.fixture
def dest(tmp_path: Path) -> Path:
    folder = tmp_path / "unpacked"
    folder.mkdir(mode=0o700)
    return folder


def _write(dest: Path, name: str, data: bytes = b"data", *, size: int | None = None) -> Path:
    return write_listed_file(dest, name, iter([data]), size=len(data) if size is None else size, component=COMPONENT)


def test_a_file_is_written_at_its_listed_name_with_its_folders(dest: Path) -> None:
    written = _write(dest, "runs/run-1/units/root/car.json", b"{}")
    assert written == dest / "runs" / "run-1" / "units" / "root" / "car.json"
    assert written.read_bytes() == b"{}"


def test_an_at_sign_in_a_name_is_accepted_when_the_caller_allows_it(dest: Path) -> None:
    written = _write(dest, "runs/run-1/plan/ILT.RULE@1.0.0.yaml")
    assert written.name == "ILT.RULE@1.0.0.yaml"


def test_an_at_sign_is_refused_when_the_caller_does_not_allow_it(dest: Path) -> None:
    with pytest.raises(IntegrityError, match="does not work on every system"):
        write_listed_file(dest, "a@b", iter([b"x"]), size=1, component=re.compile(r"[A-Za-z0-9._-]{1,255}"))


def test_a_leading_slash_is_refused_not_removed(dest: Path) -> None:
    with pytest.raises(IntegrityError, match="would be written outside its folder"):
        _write(dest, "/runs/run-1/file")
    assert not (dest / "runs").exists()


@pytest.mark.parametrize("name", ["runs/../escape", "../escape", "runs/run-1/.."])
def test_a_part_that_goes_up_is_refused(dest: Path, name: str) -> None:
    with pytest.raises(IntegrityError, match="would be written outside its folder"):
        _write(dest, name)


@pytest.mark.parametrize("name", ["runs/a\x00b", "runs\\run-1\\file", ""])
def test_a_nul_byte_a_backslash_or_an_empty_name_is_refused(dest: Path, name: str) -> None:
    with pytest.raises(IntegrityError, match="invalid name"):
        _write(dest, name)


@pytest.mark.parametrize("name", ["runs/run-1/con", "runs/run-1/NUL.txt", "runs/run-1/com1.json"])
def test_a_name_windows_reserves_for_a_device_is_refused(dest: Path, name: str) -> None:
    with pytest.raises(IntegrityError, match="does not work on every system"):
        _write(dest, name)


def test_a_part_that_ends_in_a_dot_is_refused(dest: Path) -> None:
    with pytest.raises(IntegrityError, match="does not work on every system"):
        _write(dest, "runs/run-1/file.")


def test_a_file_that_is_already_there_is_never_written_over(dest: Path) -> None:
    _write(dest, "runs/run-1/file", b"first")
    with pytest.raises(IntegrityError, match="already exists"):
        _write(dest, "runs/run-1/file", b"second")
    assert (dest / "runs" / "run-1" / "file").read_bytes() == b"first"


def test_more_bytes_than_the_listed_size_are_refused(dest: Path) -> None:
    with pytest.raises(IntegrityError, match="size limit"):
        _write(dest, "runs/run-1/file", b"12345", size=4)


@posix_only
def test_a_new_file_is_private_to_its_owner(dest: Path) -> None:
    written = _write(dest, "runs/run-1/file")
    assert stat.S_IMODE(os.stat(written).st_mode) == 0o600


def test_a_failure_to_create_the_file_is_evidence_not_persisted(dest: Path) -> None:
    with pytest.raises(RecordNotSavedError, match="cannot create"):
        write_new_file(dest / "missing-folder" / "file", iter([b"x"]), max_bytes=1, what="file")


def _tar(path: Path, name: str) -> Path:
    with tarfile.open(path, "w:gz") as tar:
        info = tarfile.TarInfo(name)
        info.size = 1
        tar.addfile(info, io.BytesIO(b"x"))
    return path


def _extract(archive: Path, dest: Path) -> list[Path]:
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    caps = ExtractionCaps(max_files=10, max_total_bytes=1024, max_member_bytes=1024)
    return extract_verified(archive, dest, expected_sha256=digest, caps=caps)


def test_bundle_extraction_still_refuses_an_at_sign_in_a_member_name(tmp_path: Path, dest: Path) -> None:
    """Only an audit package's names may hold an ``@``: the caller of the listed-file writer allows it."""
    with pytest.raises(IntegrityError, match="does not work on every system"):
        _extract(_tar(tmp_path / "a.tar.gz", "policy/a@1.rego"), dest)


def test_bundle_extraction_still_removes_one_leading_slash(tmp_path: Path, dest: Path) -> None:
    assert _extract(_tar(tmp_path / "a.tar.gz", "/data.json"), dest) == [dest / "data.json"]


def test_program_extraction_still_refuses_an_at_sign_and_a_leading_slash(tmp_path: Path) -> None:
    archive = _tar(tmp_path / "a.tar.gz", "bin/a@1")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    for member in ("bin/a@1", "/bin/a"):
        with pytest.raises(IntegrityError):
            extract_program(
                archive,
                tmp_path / "program",
                archive_format="tar.gz",
                expected_sha256=digest,
                member=member,
                max_bytes=10,
            )
