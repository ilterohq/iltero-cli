"""One named program taken out of a gzip-compressed tar or a zip archive whose digest is known."""

from __future__ import annotations

import hashlib
import io
import os
import stat
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

from iltero.core.archive import ArchiveFormat, extract_program
from iltero.core.exceptions import IntegrityError, RecordNotSavedError

PROGRAM = b"#!/bin/sh\necho pinned\n"
# A cap above the program's size and the other members'.
CAP = 1024


def _tar(path: Path, members: list[tuple[str, bytes, bytes]]) -> Path:
    """A ``.tar.gz`` of ``(name, type, data)`` members; type is a tarfile member type."""
    with tarfile.open(path, "w:gz") as tar:
        for name, kind, data in members:
            info = tarfile.TarInfo(name)
            info.type = kind
            if kind == tarfile.SYMTYPE:
                info.linkname = "/etc/passwd"
            elif kind == tarfile.REGTYPE:
                info.size = len(data)
            tar.addfile(info, io.BytesIO(data) if kind == tarfile.REGTYPE else None)
    return path


def _zip(path: Path, members: list[tuple[str, bytes, int]]) -> Path:
    """A ``.zip`` of ``(name, data, unix mode)`` members."""
    with zipfile.ZipFile(path, "w") as archive:
        for name, data, mode in members:
            info = zipfile.ZipInfo(name)
            info.external_attr = mode << 16
            archive.writestr(info, data)
    return path


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _take(archive: Path, fmt: ArchiveFormat, tmp_path: Path, member: str = "trivy", cap: int = CAP) -> Path:
    folder = tmp_path / "out"
    folder.mkdir(exist_ok=True)
    return extract_program(
        archive,
        folder / "program",
        archive_format=fmt,
        expected_sha256=_sha(archive),
        member=member,
        max_bytes=cap,
    )


def _archive(tmp_path: Path, fmt: ArchiveFormat, extra: list[tuple[str, bytes]]) -> Path:
    """An archive in ``fmt`` holding ``extra`` and then the program."""
    members = [*extra, ("trivy", PROGRAM)]
    if fmt == "zip":
        return _zip(tmp_path / "a.zip", [(name, data, stat.S_IFREG | 0o755) for name, data in members])
    return _tar(tmp_path / "a.tar.gz", [(name, tarfile.REGTYPE, data) for name, data in members])


@pytest.mark.parametrize("fmt", ["tar.gz", "zip"])
def test_the_named_program_is_written_and_nothing_else(tmp_path: Path, fmt: ArchiveFormat) -> None:
    archive = _archive(tmp_path, fmt, [("LICENSE", b"licence"), ("README.md", b"readme")])
    written = _take(archive, fmt, tmp_path)
    assert written.read_bytes() == PROGRAM
    assert [path.name for path in written.parent.iterdir()] == ["program"]
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(written).st_mode) == 0o700


@pytest.mark.parametrize("fmt", ["tar.gz", "zip"])
def test_an_archive_with_another_digest_writes_nothing(tmp_path: Path, fmt: ArchiveFormat) -> None:
    archive = _archive(tmp_path, fmt, [])
    with pytest.raises(IntegrityError, match="does not have the expected digest"):
        extract_program(
            archive,
            tmp_path / "out-program",
            archive_format=fmt,
            expected_sha256="0" * 64,
            member="trivy",
            max_bytes=CAP,
        )
    assert not (tmp_path / "out-program").exists()


@pytest.mark.parametrize("fmt", ["tar.gz", "zip"])
def test_a_program_larger_than_its_cap_is_refused(tmp_path: Path, fmt: ArchiveFormat) -> None:
    archive = _archive(tmp_path, fmt, [])
    with pytest.raises(IntegrityError):
        _take(archive, fmt, tmp_path, cap=len(PROGRAM) - 1)


@pytest.mark.parametrize("fmt", ["tar.gz", "zip"])
def test_an_archive_without_the_program_is_refused(tmp_path: Path, fmt: ArchiveFormat) -> None:
    archive = _archive(tmp_path, fmt, [])
    with pytest.raises(IntegrityError):
        _take(archive, fmt, tmp_path, member="checkov")


def test_a_program_that_is_a_link_in_a_tar_archive_is_refused(tmp_path: Path) -> None:
    archive = _tar(tmp_path / "a.tar.gz", [("trivy", tarfile.SYMTYPE, b"")])
    with pytest.raises(IntegrityError, match="not a regular file"):
        _take(archive, "tar.gz", tmp_path)


def test_a_program_that_is_a_link_in_a_zip_archive_is_refused(tmp_path: Path) -> None:
    archive = _zip(tmp_path / "a.zip", [("trivy", b"/etc/passwd", stat.S_IFLNK | 0o777)])
    with pytest.raises(IntegrityError, match="not a plain file"):
        _take(archive, "zip", tmp_path)


def test_a_tar_archive_holding_the_program_twice_is_refused(tmp_path: Path) -> None:
    archive = _tar(tmp_path / "a.tar.gz", [("trivy", tarfile.REGTYPE, PROGRAM), ("trivy", tarfile.REGTYPE, b"other")])
    with pytest.raises(IntegrityError, match="more than once"):
        _take(archive, "tar.gz", tmp_path)


@pytest.mark.parametrize("member", ["../trivy", "/trivy", "./trivy", "a\\b", ""])
def test_a_member_name_that_is_not_an_exact_relative_name_is_refused_before_the_archive_is_read(
    tmp_path: Path, member: str
) -> None:
    with pytest.raises(IntegrityError, match="exact relative name|invalid name|outside its folder|every system"):
        extract_program(
            tmp_path / "no-such-archive.tar.gz",
            tmp_path / "program",
            archive_format="tar.gz",
            expected_sha256="0" * 64,
            member=member,
            max_bytes=CAP,
        )


def test_an_existing_destination_is_never_overwritten(tmp_path: Path) -> None:
    archive = _tar(tmp_path / "a.tar.gz", [("trivy", tarfile.REGTYPE, PROGRAM)])
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "program").write_bytes(b"kept")
    with pytest.raises(RecordNotSavedError):
        _take(archive, "tar.gz", tmp_path)
    assert (tmp_path / "out" / "program").read_bytes() == b"kept"


def test_a_zip_archive_holding_the_program_twice_is_refused(tmp_path: Path) -> None:
    with zipfile.ZipFile(tmp_path / "a.zip", "w") as archive, pytest.warns(UserWarning, match="Duplicate name"):
        archive.writestr("trivy", PROGRAM)
        archive.writestr("trivy", b"other")
    with pytest.raises(IntegrityError, match="2 times"):
        _take(tmp_path / "a.zip", "zip", tmp_path)


def test_an_encrypted_zip_entry_is_refused(tmp_path: Path) -> None:
    archive = _zip(tmp_path / "a.zip", [("trivy", PROGRAM, stat.S_IFREG | 0o755)])
    # Set the encrypted flag in the central directory, which the reader trusts.
    data = bytearray(archive.read_bytes())
    central = data.index(b"PK\x01\x02")
    data[central + 8] |= 0x1
    archive.write_bytes(bytes(data))
    with pytest.raises(IntegrityError, match="not a plain file"):
        _take(archive, "zip", tmp_path)


def test_a_zip_entry_with_no_unix_mode_is_taken_as_a_plain_file(tmp_path: Path) -> None:
    """An archive made on Windows records no Unix mode for its members."""
    archive = _zip(tmp_path / "a.zip", [("trivy.exe", PROGRAM, 0)])
    assert _take(archive, "zip", tmp_path, member="trivy.exe").read_bytes() == PROGRAM


def test_a_program_that_is_a_hard_link_in_a_tar_archive_is_refused(tmp_path: Path) -> None:
    with tarfile.open(tmp_path / "a.tar.gz", "w:gz") as tar:
        info = tarfile.TarInfo("trivy")
        info.type = tarfile.LNKTYPE
        info.linkname = "LICENSE"
        tar.addfile(info)
    with pytest.raises(IntegrityError, match="not a regular file"):
        _take(tmp_path / "a.tar.gz", "tar.gz", tmp_path)


def test_a_directory_with_the_program_s_name_is_refused(tmp_path: Path) -> None:
    archive = _tar(tmp_path / "a.tar.gz", [("trivy", tarfile.DIRTYPE, b"")])
    with pytest.raises(IntegrityError, match="not a regular file"):
        _take(archive, "tar.gz", tmp_path)


def test_a_refused_archive_leaves_nothing_at_the_destination(tmp_path: Path) -> None:
    """The first copy is written before the second is seen, and is then removed."""
    archive = _tar(tmp_path / "a.tar.gz", [("trivy", tarfile.REGTYPE, PROGRAM), ("trivy", tarfile.REGTYPE, b"other")])
    with pytest.raises(IntegrityError):
        _take(archive, "tar.gz", tmp_path)
    assert not (tmp_path / "out" / "program").exists()
