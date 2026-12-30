"""Copying a downloaded file into a private folder, checked against its expected digest and size."""

from __future__ import annotations

import errno
import hashlib
import io
import os
from pathlib import Path
from typing import IO

import pytest

from iltero.core import checked_copy
from iltero.core.checked_copy import copy_checked
from iltero.core.exceptions import IntegrityError, RecordNotSavedError


def test_a_copied_download_must_have_the_pinned_digest_and_size(tmp_path: Path) -> None:
    source = tmp_path / "file.whl"
    source.write_bytes(b"content")
    with pytest.raises(IntegrityError, match="does not have the expected digest"):
        copy_checked(source, tmp_path / "a", expected_sha256="0" * 64, max_bytes=100)
    with pytest.raises(IntegrityError, match="larger than 3 bytes"):
        copy_checked(source, tmp_path / "b", expected_sha256=hashlib.sha256(b"content").hexdigest(), max_bytes=3)
    assert not (tmp_path / "a").exists() and not (tmp_path / "b").exists()
    copy_checked(source, tmp_path / "c", expected_sha256=hashlib.sha256(b"content").hexdigest(), max_bytes=100)
    assert (tmp_path / "c").read_bytes() == b"content"


def test_a_copy_never_replaces_a_file_already_there(tmp_path: Path) -> None:
    source = tmp_path / "file.whl"
    source.write_bytes(b"content")
    (tmp_path / "there").write_bytes(b"kept")
    with pytest.raises(RecordNotSavedError, match="cannot create"):
        copy_checked(source, tmp_path / "there", expected_sha256=hashlib.sha256(b"content").hexdigest(), max_bytes=100)
    assert (tmp_path / "there").read_bytes() == b"kept"


class _FullDisk(io.RawIOBase):
    """A file on a full disk: every write fails."""

    def writable(self) -> bool:
        return True

    def write(self, data: object) -> int:
        raise OSError(errno.ENOSPC, "No space left on device")


def test_a_disk_found_full_only_when_the_copy_is_closed_is_reported_and_leaves_no_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "source"
    source.write_bytes(b"content")

    fdopen = os.fdopen

    def opened(fd: int, mode: str) -> IO[bytes]:
        if mode != "wb":
            return fdopen(fd, mode)
        os.close(fd)
        return io.BufferedWriter(_FullDisk())

    monkeypatch.setattr(checked_copy.os, "fdopen", opened)
    with pytest.raises(RecordNotSavedError, match="cannot copy source: No space left"):
        copy_checked(source, tmp_path / "copy", expected_sha256="0" * 64, max_bytes=100)
    assert not (tmp_path / "copy").exists()
