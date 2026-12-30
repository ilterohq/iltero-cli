"""Archive extraction: digest-bound, refuses every escape, caps enforced while writing."""

from __future__ import annotations

import hashlib
import io
import os
import stat
import sys
import tarfile
from pathlib import Path

import pytest

from iltero.core.archive import ExtractionCaps, extract_verified, read_member
from iltero.core.exceptions import IntegrityError, RecordNotSavedError

CAPS = ExtractionCaps(max_files=100, max_total_bytes=1024 * 1024, max_member_bytes=256 * 1024)
posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")


class _Zeros(io.RawIOBase):
    """A read-only stream of ``size`` zero bytes, so a large member costs no disk."""

    def __init__(self, size: int) -> None:
        self.remaining = size

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: bytearray | memoryview) -> int:  # type: ignore[override]
        n = min(len(buffer), self.remaining)
        buffer[:n] = bytes(n)
        self.remaining -= n
        return n


def _archive(path: Path, members: list[tuple[tarfile.TarInfo, bytes | int | None]]) -> Path:
    with tarfile.open(path, "w:gz") as tar:
        for info, payload in members:
            if isinstance(payload, bytes):
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))
            elif isinstance(payload, int):
                info.size = payload
                tar.addfile(info, io.BufferedReader(_Zeros(payload)))  # type: ignore[arg-type]
            else:
                tar.addfile(info)
    return path


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _extract(archive: Path, dest: Path, caps: ExtractionCaps = CAPS) -> list[Path]:
    return extract_verified(archive, dest, expected_sha256=_sha(archive), caps=caps)


def _file(name: str, data: bytes = b"x") -> tuple[tarfile.TarInfo, bytes]:
    return tarfile.TarInfo(name), data


def _dir(name: str) -> tuple[tarfile.TarInfo, None]:
    info = tarfile.TarInfo(name)
    info.type = tarfile.DIRTYPE
    return info, None


def _link(name: str, target: str, kind: bytes) -> tuple[tarfile.TarInfo, None]:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.linkname = target
    return info, None


@pytest.fixture
def dest(tmp_path: Path) -> Path:
    d = tmp_path / "dest"
    d.mkdir(0o700)
    return d


class TestHappyPath:
    def test_files_and_directories_are_extracted(self, tmp_path: Path, dest: Path) -> None:
        archive = _archive(tmp_path / "a.tar.gz", [_dir("policy"), _file("policy/a.rego", b"package a"), _file("b")])
        written = _extract(archive, dest)
        assert written == [dest / "policy" / "a.rego", dest / "b"]
        assert (dest / "policy" / "a.rego").read_bytes() == b"package a"

    def test_opa_bundle_member_names_with_a_leading_slash_are_accepted(self, tmp_path: Path, dest: Path) -> None:
        """``opa build`` writes ``/.manifest``, ``/data.json``, ``/pkg/x.rego``."""
        archive = _archive(
            tmp_path / "a.tar.gz", [_file("/.manifest", b"{}"), _file("/data.json", b"{}"), _file("/pkg/x.rego")]
        )
        written = _extract(archive, dest)
        assert written == [dest / ".manifest", dest / "data.json", dest / "pkg" / "x.rego"]

    def test_dot_directory_members_are_skipped(self, tmp_path: Path, dest: Path) -> None:
        """``tar -C dir -czf x.tgz .`` lists ``.`` and ``./f``."""
        archive = _archive(tmp_path / "a.tar.gz", [_dir("."), _dir("./"), _file("./f", b"1")])
        assert _extract(archive, dest) == [dest / "f"]

    def test_missing_parent_directories_are_created(self, tmp_path: Path, dest: Path) -> None:
        archive = _archive(tmp_path / "a.tar.gz", [_file("deep/er/file")])
        _extract(archive, dest)
        assert (dest / "deep" / "er" / "file").exists()

    @posix_only
    def test_every_written_level_is_private(self, tmp_path: Path, dest: Path) -> None:
        archive = _archive(tmp_path / "a.tar.gz", [_file("d/e/f")])
        _extract(archive, dest)
        assert stat.S_IMODE((dest / "d").stat().st_mode) == 0o700
        assert stat.S_IMODE((dest / "d" / "e").stat().st_mode) == 0o700
        assert stat.S_IMODE((dest / "d" / "e" / "f").stat().st_mode) == 0o600

    def test_an_existing_file_is_never_overwritten(self, tmp_path: Path, dest: Path) -> None:
        (dest / "b").write_bytes(b"keep")
        archive = _archive(tmp_path / "a.tar.gz", [_file("b", b"new")])
        with pytest.raises(IntegrityError, match="already exists"):
            _extract(archive, dest)
        assert (dest / "b").read_bytes() == b"keep"


class TestDigest:
    def test_wrong_digest_writes_nothing(self, tmp_path: Path, dest: Path) -> None:
        archive = _archive(tmp_path / "a.tar.gz", [_file("a")])
        with pytest.raises(IntegrityError, match="does not have the expected digest"):
            extract_verified(archive, dest, expected_sha256="0" * 64, caps=CAPS)
        assert list(dest.iterdir()) == []

    def test_digest_is_case_insensitive(self, tmp_path: Path, dest: Path) -> None:
        archive = _archive(tmp_path / "a.tar.gz", [_file("a")])
        extract_verified(archive, dest, expected_sha256=_sha(archive).upper(), caps=CAPS)
        assert (dest / "a").exists()


class TestEscapes:
    @pytest.mark.parametrize(
        "name",
        [
            "//etc/passwd",
            "/../outside",
            "../outside",
            "a/../../outside",
            "a\\b",
            "C:/x",
            "",
            "sp ace",
            "a:b",
            "x" * 300,
        ],
    )
    def test_unsafe_names_are_refused(self, tmp_path: Path, dest: Path, name: str) -> None:
        info = tarfile.TarInfo(name or "placeholder")
        info.name = name
        with tarfile.open(tmp_path / "a.tar.gz", "w:gz") as tar:
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
        with pytest.raises(IntegrityError):
            _extract(tmp_path / "a.tar.gz", dest)
        assert not (tmp_path / "outside").exists()

    def test_a_dot_file_member_is_refused(self, tmp_path: Path, dest: Path) -> None:
        archive = _archive(tmp_path / "a.tar.gz", [_file(".", b"x")])
        with pytest.raises(IntegrityError):
            _extract(archive, dest)

    def test_symlink_then_write_through_it_is_refused(self, tmp_path: Path, dest: Path) -> None:
        outside = tmp_path / "outside"
        outside.mkdir()
        archive = _archive(
            tmp_path / "a.tar.gz",
            [_link("link", str(outside), tarfile.SYMTYPE), _file("link/pwned", b"x")],
        )
        with pytest.raises(IntegrityError, match="not a regular file or folder"):
            _extract(archive, dest)
        assert not (outside / "pwned").exists()
        assert not (dest / "link").exists()

    @posix_only
    def test_a_pre_existing_link_in_dest_is_not_written_through(self, tmp_path: Path, dest: Path) -> None:
        outside = tmp_path / "outside"
        outside.mkdir(0o700)
        (dest / "lnk").symlink_to(outside)
        archive = _archive(tmp_path / "a.tar.gz", [_file("lnk/pwned", b"x")])
        with pytest.raises(IntegrityError, match="cannot create a folder"):
            _extract(archive, dest)
        assert not (outside / "pwned").exists()

    def test_hardlink_is_refused(self, tmp_path: Path, dest: Path) -> None:
        archive = _archive(tmp_path / "a.tar.gz", [_file("a"), _link("b", "a", tarfile.LNKTYPE)])
        with pytest.raises(IntegrityError, match="not a regular file or folder"):
            _extract(archive, dest)

    @pytest.mark.parametrize("kind", [tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.FIFOTYPE])
    def test_devices_and_pipes_are_refused(self, tmp_path: Path, dest: Path, kind: bytes) -> None:
        info = tarfile.TarInfo("dev")
        info.type = kind
        archive = _archive(tmp_path / "a.tar.gz", [(info, None)])
        with pytest.raises(IntegrityError):
            _extract(archive, dest)

    def test_sparse_member_is_refused(self, tmp_path: Path, dest: Path) -> None:
        info = tarfile.TarInfo("sparse")
        info.type = tarfile.GNUTYPE_SPARSE
        archive = _archive(tmp_path / "a.tar.gz", [(info, b"x" * 600)])
        with pytest.raises(IntegrityError):
            _extract(archive, dest)

    def test_case_collision_is_refused(self, tmp_path: Path, dest: Path) -> None:
        archive = _archive(
            tmp_path / "a.tar.gz", [_file("Artifacts/SHA256-ABC", b"1"), _file("artifacts/sha256-abc", b"2")]
        )
        with pytest.raises(IntegrityError, match="clash"):
            _extract(archive, dest)

    def test_exact_duplicate_is_refused(self, tmp_path: Path, dest: Path) -> None:
        archive = _archive(tmp_path / "a.tar.gz", [_file("a", b"1"), _file("a", b"2")])
        with pytest.raises(IntegrityError, match="clash"):
            _extract(archive, dest)

    @pytest.mark.parametrize("name", ["nul", "CON.rego", "aux/x", "com1.json", "trailing.", "Lpt9"])
    def test_windows_reserved_and_trailing_dot_names_are_refused(self, tmp_path: Path, dest: Path, name: str) -> None:
        archive = _archive(tmp_path / "a.tar.gz", [_file(name)])
        with pytest.raises(IntegrityError, match="does not work on every system"):
            _extract(archive, dest)


class TestCaps:
    def test_bomb_is_stopped_at_the_total_cap_not_at_the_header(self, tmp_path: Path, dest: Path) -> None:
        """A few KB of gzip expanding to far more than the cap: the write stops
        at the cap, whatever the header claims."""
        archive = _archive(tmp_path / "a.tar.gz", [(tarfile.TarInfo("zeros"), 8 * 1024 * 1024)])
        assert archive.stat().st_size < 64 * 1024
        caps = ExtractionCaps(max_files=10, max_total_bytes=1024 * 1024, max_member_bytes=16 * 1024 * 1024)
        with pytest.raises(IntegrityError, match="more than the CLI allows"):
            _extract(archive, dest, caps)
        assert (dest / "zeros").stat().st_size <= caps.max_total_bytes + 64 * 1024

    def test_oversized_header_cannot_exhaust_memory(self, tmp_path: Path, dest: Path) -> None:
        """A long-name header claiming a huge size is read before any member is
        seen; the capped stream refuses it before it is buffered whole."""
        info = tarfile.TarInfo("longname")
        info.type = tarfile.GNUTYPE_LONGNAME
        archive = _archive(tmp_path / "a.tar.gz", [(info, 64 * 1024 * 1024)])
        caps = ExtractionCaps(max_files=10, max_total_bytes=1024 * 1024, max_member_bytes=1024 * 1024)
        with pytest.raises(IntegrityError, match="cannot read|more than the CLI allows"):
            _extract(archive, dest, caps)

    def test_member_over_its_own_cap_is_refused_before_writing(self, tmp_path: Path, dest: Path) -> None:
        archive = _archive(tmp_path / "a.tar.gz", [_file("big", b"x" * 300)])
        caps = ExtractionCaps(max_files=10, max_total_bytes=1024, max_member_bytes=200)
        with pytest.raises(IntegrityError, match="is larger than 200 bytes"):
            _extract(archive, dest, caps)
        assert not (dest / "big").exists()

    def test_too_many_members_is_refused(self, tmp_path: Path, dest: Path) -> None:
        members = [_file(f"f{i}", b"") for i in range(10_001)]
        archive = _archive(tmp_path / "a.tar.gz", members)
        caps = ExtractionCaps(max_files=10_000, max_total_bytes=1024 * 1024, max_member_bytes=1024)
        with pytest.raises(IntegrityError, match="more than 10000 entries"):
            _extract(archive, dest, caps)


class TestFailures:
    def test_not_a_gzip_tar_is_an_integrity_failure(self, tmp_path: Path, dest: Path) -> None:
        bogus = tmp_path / "a.tar.gz"
        bogus.write_bytes(b"this is not an archive")
        with pytest.raises(IntegrityError, match="cannot read the archive"):
            _extract(bogus, dest)

    def test_truncated_archive_is_an_integrity_failure(self, tmp_path: Path, dest: Path) -> None:
        archive = _archive(tmp_path / "a.tar.gz", [_file("a", b"x" * 100_000)])
        truncated = tmp_path / "t.tar.gz"
        truncated.write_bytes(archive.read_bytes()[: archive.stat().st_size // 2])
        with pytest.raises(IntegrityError, match="cannot read the archive"):
            _extract(truncated, dest)

    def test_write_failure_is_evidence_not_persisted(
        self, tmp_path: Path, dest: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        archive = _archive(tmp_path / "a.tar.gz", [_file("a", b"x")])
        real_open = os.open

        def failing_open(path: object, flags: int, mode: int = 0o777, **kwargs: object) -> int:
            if flags & os.O_CREAT:
                raise OSError(28, "No space left on device")
            return real_open(path, flags, mode, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(os, "open", failing_open)
        with pytest.raises(RecordNotSavedError, match="No space left"):
            _extract(archive, dest)


class TestReadMember:
    def _read(self, archive: Path, name: str = "A.rego", *, max_bytes: int = 1024, max_members: int = 10) -> bytes:
        return read_member(
            archive, expected_sha256=_sha(archive), name=name, max_bytes=max_bytes, max_members=max_members
        )

    @pytest.mark.parametrize("stored", ["A.rego", "/A.rego"])
    def test_the_file_is_found_with_or_without_a_leading_slash(self, tmp_path: Path, stored: str) -> None:
        archive = _archive(tmp_path / "a.tar.gz", [_file("B.rego", b"other"), _file(stored, b"module")])
        assert self._read(archive) == b"module"

    def test_a_wrong_digest_is_refused(self, tmp_path: Path) -> None:
        archive = _archive(tmp_path / "a.tar.gz", [_file("A.rego")])
        with pytest.raises(IntegrityError, match="does not have the expected digest"):
            read_member(archive, expected_sha256="0" * 64, name="A.rego", max_bytes=10, max_members=10)

    def test_a_missing_file_is_refused(self, tmp_path: Path) -> None:
        archive = _archive(tmp_path / "a.tar.gz", [_file("B.rego")])
        with pytest.raises(IntegrityError, match="does not hold"):
            self._read(archive)

    def test_the_file_twice_under_either_name_is_refused(self, tmp_path: Path) -> None:
        archive = _archive(tmp_path / "a.tar.gz", [_file("A.rego"), _file("/A.rego")])
        with pytest.raises(IntegrityError, match="more than once"):
            self._read(archive)

    def test_a_link_is_refused(self, tmp_path: Path) -> None:
        archive = _archive(tmp_path / "a.tar.gz", [_link("A.rego", "B.rego", tarfile.SYMTYPE)])
        with pytest.raises(IntegrityError, match="not a regular file"):
            self._read(archive)

    def test_a_file_over_the_cap_is_refused(self, tmp_path: Path) -> None:
        archive = _archive(tmp_path / "a.tar.gz", [_file("A.rego", b"x" * 20)])
        with pytest.raises(IntegrityError, match="not a regular file of at most 10"):
            self._read(archive, max_bytes=10)

    def test_too_many_members_are_refused(self, tmp_path: Path) -> None:
        archive = _archive(tmp_path / "a.tar.gz", [_file("B.rego"), _file("C.rego"), _file("A.rego")])
        with pytest.raises(IntegrityError, match="more than 2 entries"):
            self._read(archive, max_bytes=64 * 1024, max_members=2)

    @pytest.mark.parametrize(
        "name, reason",
        [
            ("../A.rego", "would be written outside its folder"),
            ("dir/A.rego", "plain file name"),
            ("/A.rego", "would be written outside its folder"),
            ("", "invalid name"),
        ],
    )
    def test_only_a_plain_file_name_may_be_asked_for(self, tmp_path: Path, name: str, reason: str) -> None:
        archive = _archive(tmp_path / "a.tar.gz", [_file("A.rego")])
        with pytest.raises(IntegrityError, match=reason):
            self._read(archive, name)

    def test_nothing_is_written_beside_the_archive(self, tmp_path: Path) -> None:
        archive = _archive(tmp_path / "a.tar.gz", [_file("A.rego")])
        before = sorted(path.name for path in tmp_path.iterdir())
        self._read(archive)
        assert sorted(path.name for path in tmp_path.iterdir()) == before
