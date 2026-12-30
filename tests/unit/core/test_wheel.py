"""Unpacking a wheel whose digest is known, and checking the unpacked folder before each run."""

from __future__ import annotations

import base64
import hashlib
import os
import stat
import sys
import zipfile
from pathlib import Path

import pytest

from iltero.core.exceptions import IntegrityError
from iltero.core.wheel import (
    UnpackedFile,
    WheelCaps,
    merged_files,
    unpack_wheel,
    unpacked_problems,
    wheel_files,
)

CAPS = WheelCaps(max_members=50, max_member_bytes=1024, max_total_bytes=4096)
INFO = "pkg-1.0.dist-info"


def _row(name: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return f"{name},sha256={digest},{len(data)}\n"


def _wheel(path: Path, files: dict[str, bytes], *, listed: dict[str, bytes] | None = None, mode: int = 0) -> Path:
    """A wheel of ``files`` whose RECORD lists ``listed`` (``files`` by default) and itself without a digest."""
    record = "".join(_row(name, data) for name, data in (files if listed is None else listed).items())
    record += f"{INFO}/RECORD,,\n"
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in files.items():
            info = zipfile.ZipInfo(name)
            info.external_attr = mode << 16
            archive.writestr(info, data)
        archive.writestr(f"{INFO}/RECORD", record)
    return path


def _write_raw_wheel(path: Path, record: str, files: dict[str, bytes]) -> None:
    """A wheel whose RECORD is ``record`` exactly, then a row for itself."""
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
        archive.writestr(f"{INFO}/RECORD", record + f"{INFO}/RECORD,,\n")


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _folder(tmp_path: Path) -> Path:
    folder = tmp_path / "site"
    folder.mkdir(mode=0o700, exist_ok=True)
    return folder


def _unpack(wheel: Path, tmp_path: Path) -> dict[str, UnpackedFile]:
    return unpack_wheel(wheel, _folder(tmp_path), expected_sha256=_sha(wheel), caps=CAPS)


PACKAGE = {"pkg/__init__.py": b"VALUE = 1\n", f"{INFO}/METADATA": b"Name: pkg\n"}


def test_a_wheel_s_files_are_unpacked_with_their_digests(tmp_path: Path) -> None:
    written = _unpack(_wheel(tmp_path / "pkg.whl", PACKAGE), tmp_path)
    assert (tmp_path / "site" / "pkg" / "__init__.py").read_bytes() == b"VALUE = 1\n"
    assert written["pkg/__init__.py"] == UnpackedFile(hashlib.sha256(b"VALUE = 1\n").hexdigest(), 10)
    assert f"{INFO}/RECORD" in written


def test_a_wheel_with_another_digest_writes_nothing(tmp_path: Path) -> None:
    wheel = _wheel(tmp_path / "pkg.whl", PACKAGE)
    with pytest.raises(IntegrityError, match="does not have the expected digest"):
        unpack_wheel(wheel, _folder(tmp_path), expected_sha256="0" * 64, caps=CAPS)
    assert list((tmp_path / "site").iterdir()) == []


def test_a_file_that_differs_from_its_record_row_is_refused(tmp_path: Path) -> None:
    wheel = _wheel(tmp_path / "pkg.whl", PACKAGE, listed={**PACKAGE, "pkg/__init__.py": b"VALUE = 2\n"})
    with pytest.raises(IntegrityError, match="does not match its RECORD row"):
        _unpack(wheel, tmp_path)


def test_a_file_the_record_does_not_list_is_refused(tmp_path: Path) -> None:
    wheel = _wheel(tmp_path / "pkg.whl", {**PACKAGE, "evil.pth": b"import os\n"}, listed=PACKAGE)
    with pytest.raises(IntegrityError, match="is not listed in its RECORD"):
        _unpack(wheel, tmp_path)


def test_a_record_that_lists_a_file_the_wheel_does_not_hold_is_refused(tmp_path: Path) -> None:
    wheel = _wheel(tmp_path / "pkg.whl", PACKAGE, listed={**PACKAGE, "pkg/missing.py": b""})
    with pytest.raises(IntegrityError, match="does not hold"):
        _unpack(wheel, tmp_path)


def test_documents_in_the_data_folder_are_not_unpacked(tmp_path: Path) -> None:
    files = {**PACKAGE, "pkg-1.0.data/data/share/doc/pkg/README": b"docs\n"}
    written = _unpack(_wheel(tmp_path / "pkg.whl", files), tmp_path)
    assert "pkg-1.0.data/data/share/doc/pkg/README" not in written
    assert not (tmp_path / "site" / "pkg-1.0.data").exists()


def test_console_scripts_are_not_unpacked(tmp_path: Path) -> None:
    files = {**PACKAGE, "pkg-1.0.data/scripts/pkg": b"#!python\n"}
    written = _unpack(_wheel(tmp_path / "pkg.whl", files), tmp_path)
    assert "pkg-1.0.data/scripts/pkg" not in written
    assert not (tmp_path / "site" / "pkg-1.0.data").exists()


def test_files_meant_outside_the_folder_are_refused(tmp_path: Path) -> None:
    files = {**PACKAGE, "pkg-1.0.data/headers/pkg.h": b"int x;\n"}
    with pytest.raises(IntegrityError, match="meant outside the folder"):
        _unpack(_wheel(tmp_path / "pkg.whl", files), tmp_path)


@pytest.mark.parametrize(
    "name",
    [
        "../escape.py",
        "/etc/escape.py",
        "C:/escape.py",
        "pkg/x.py:stream",
        "pkg/trailing.",
        "pkg/trailing ",
        "pkg//double.py",
        "./pkg/dot.py",
        pytest.param(
            "pkg\\escape.py",
            marks=pytest.mark.skipif(sys.platform == "win32", reason="Windows' zipfile turns a backslash into a slash"),
        ),
    ],
)
def test_a_member_name_that_could_escape_or_is_not_written_plainly_is_refused(tmp_path: Path, name: str) -> None:
    wheel = _wheel(tmp_path / "pkg.whl", {**PACKAGE, name: b"x"})
    with pytest.raises(IntegrityError, match="invalid name|leaves the folder"):
        _unpack(wheel, tmp_path)


@pytest.mark.parametrize("name", ["pkg/CON", "pkg/aux.py", "nul/x.py"])
def test_a_member_named_after_a_windows_device_is_refused(tmp_path: Path, name: str) -> None:
    with pytest.raises(IntegrityError, match="Windows device"):
        _unpack(_wheel(tmp_path / "pkg.whl", {**PACKAGE, name: b"x"}), tmp_path)


def test_two_members_that_are_one_file_on_a_case_insensitive_filesystem_are_refused(tmp_path: Path) -> None:
    wheel = _wheel(tmp_path / "pkg.whl", {**PACKAGE, "pkg/Mod.py": b"a", "pkg/mod.py": b"b"})
    with pytest.raises(IntegrityError, match="treat as one file"):
        _unpack(wheel, tmp_path)


def test_a_link_in_a_wheel_is_refused(tmp_path: Path) -> None:
    wheel = _wheel(tmp_path / "pkg.whl", PACKAGE, mode=stat.S_IFLNK | 0o777)
    with pytest.raises(IntegrityError, match="not a plain file"):
        _unpack(wheel, tmp_path)


def test_a_member_over_its_cap_is_refused(tmp_path: Path) -> None:
    wheel = _wheel(tmp_path / "pkg.whl", {**PACKAGE, "pkg/big.bin": b"x" * 2048})
    with pytest.raises(IntegrityError, match="at most 1024 bytes"):
        _unpack(wheel, tmp_path)


def test_a_wheel_with_too_many_members_is_refused(tmp_path: Path) -> None:
    wheel = _wheel(tmp_path / "pkg.whl", {f"pkg/m{index}.py": b"" for index in range(60)})
    with pytest.raises(IntegrityError, match="more than 50 entries"):
        _unpack(wheel, tmp_path)


def test_two_wheels_that_give_the_same_file_are_refused(tmp_path: Path) -> None:
    _unpack(_wheel(tmp_path / "a.whl", PACKAGE), tmp_path)
    other = _wheel(tmp_path / "b.whl", {"pkg/__init__.py": b"VALUE = 1\n"})
    with pytest.raises(IntegrityError, match="Two wheels give the same file"):
        _unpack(other, tmp_path)


def test_an_encrypted_member_is_refused(tmp_path: Path) -> None:
    wheel = _wheel(tmp_path / "pkg.whl", PACKAGE)
    data = bytearray(wheel.read_bytes())
    data[data.index(b"PK\x01\x02") + 8] |= 0x1
    wheel.write_bytes(bytes(data))
    with pytest.raises(IntegrityError, match="not a plain file"):
        _unpack(wheel, tmp_path)


def test_a_wheel_over_its_total_cap_is_refused(tmp_path: Path) -> None:
    files = {f"pkg/m{index}.bin": b"x" * 1000 for index in range(5)}
    with pytest.raises(IntegrityError, match="more than 4096 bytes"):
        _unpack(_wheel(tmp_path / "pkg.whl", files), tmp_path)


def test_a_record_digest_that_is_not_sha256_is_refused(tmp_path: Path) -> None:
    _write_raw_wheel(tmp_path / "pkg.whl", "pkg/__init__.py,md5=abc,1\n", {"pkg/__init__.py": b"x"})
    with pytest.raises(IntegrityError, match="not SHA-256"):
        _unpack(tmp_path / "pkg.whl", tmp_path)


def test_a_record_row_that_is_not_three_fields_is_refused(tmp_path: Path) -> None:
    _write_raw_wheel(tmp_path / "pkg.whl", "pkg/__init__.py\n", {"pkg/__init__.py": b"x"})
    with pytest.raises(IntegrityError, match="path, digest, size"):
        _unpack(tmp_path / "pkg.whl", tmp_path)


def test_a_record_that_lists_a_path_twice_is_refused(tmp_path: Path) -> None:
    row = _row("pkg/__init__.py", b"x")
    _write_raw_wheel(tmp_path / "pkg.whl", row + row, {"pkg/__init__.py": b"x"})
    with pytest.raises(IntegrityError, match="twice"):
        _unpack(tmp_path / "pkg.whl", tmp_path)


def test_a_member_of_the_right_digest_but_another_size_is_refused(tmp_path: Path) -> None:
    digest = base64.urlsafe_b64encode(hashlib.sha256(b"x").digest()).rstrip(b"=").decode()
    _write_raw_wheel(tmp_path / "pkg.whl", f"pkg/__init__.py,sha256={digest},2\n", {"pkg/__init__.py": b"x"})
    with pytest.raises(IntegrityError, match="does not match its RECORD row"):
        _unpack(tmp_path / "pkg.whl", tmp_path)


def test_a_record_of_a_package_the_wheel_carries_inside_its_code_is_an_ordinary_file(tmp_path: Path) -> None:
    vendored = {**PACKAGE, "pkg/_vendor/dep-1.0.dist-info/RECORD": b"dep/__init__.py,,\n"}
    written = _unpack(_wheel(tmp_path / "pkg.whl", vendored), tmp_path)
    assert "pkg/_vendor/dep-1.0.dist-info/RECORD" in written


def test_a_data_folder_of_another_package_is_refused(tmp_path: Path) -> None:
    with pytest.raises(IntegrityError, match="meant outside the folder"):
        _unpack(_wheel(tmp_path / "pkg.whl", {**PACKAGE, "other-2.0.data/purelib/x.py": b"x"}), tmp_path)


def test_a_damaged_wheel_is_refused(tmp_path: Path) -> None:
    (tmp_path / "pkg.whl").write_bytes(b"not a zip archive")
    with pytest.raises(IntegrityError, match="cannot read the wheel"):
        _unpack(tmp_path / "pkg.whl", tmp_path)


def test_a_member_whose_compressed_data_is_damaged_is_refused_as_unreadable(tmp_path: Path) -> None:
    payload = b"VALUE = 1\n" * 50
    wheel = tmp_path / "pkg.whl"
    record = _row("pkg/__init__.py", payload) + f"{INFO}/RECORD,,\n"
    with zipfile.ZipFile(wheel, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("pkg/__init__.py", payload)
        archive.writestr(f"{INFO}/RECORD", record)
    data = bytearray(wheel.read_bytes())
    start = data.index(b"PK\x03\x04") + 30 + len("pkg/__init__.py")
    data[start : start + 8] = b"\xff" * 8
    wheel.write_bytes(bytes(data))
    with pytest.raises(IntegrityError, match="cannot read the wheel"):
        _unpack(wheel, tmp_path)


def test_a_member_under_a_path_that_is_a_file_is_refused_as_a_bad_wheel(tmp_path: Path) -> None:
    with pytest.raises(IntegrityError, match="cannot make a folder"):
        _unpack(_wheel(tmp_path / "pkg.whl", {**PACKAGE, "pkg/a": b"x", "pkg/a/b.py": b"y"}), tmp_path)


def test_the_files_a_wheel_holds_are_the_ones_it_unpacks(tmp_path: Path) -> None:
    """What the folder must hold is worked out from the wheel again, never kept in the folder."""
    wheel = _wheel(tmp_path / "pkg.whl", {**PACKAGE, "pkg-1.0.data/scripts/pkg": b"#!python\n"})
    assert wheel_files(wheel, expected_sha256=_sha(wheel), caps=CAPS) == _unpack(wheel, tmp_path)


def test_a_wheel_without_one_record_is_refused(tmp_path: Path) -> None:
    with zipfile.ZipFile(tmp_path / "pkg.whl", "w") as archive:
        archive.writestr("pkg/__init__.py", b"")
    with pytest.raises(IntegrityError, match="exactly one RECORD"):
        _unpack(tmp_path / "pkg.whl", tmp_path)


class TestTheUnpackedFolder:
    @pytest.fixture
    def unpacked(self, tmp_path: Path) -> dict[str, UnpackedFile]:
        return _unpack(_wheel(tmp_path / "pkg.whl", PACKAGE), tmp_path)

    def test_a_folder_as_it_was_unpacked_has_no_problem(
        self, tmp_path: Path, unpacked: dict[str, UnpackedFile]
    ) -> None:
        assert unpacked_problems(tmp_path / "site", unpacked) == []

    @pytest.mark.parametrize("name", ["evil.pth", "sitecustomize.py", "pkg/__pycache__/__init__.cpython-313.pyc"])
    def test_a_file_no_wheel_holds_is_a_problem(
        self, tmp_path: Path, unpacked: dict[str, UnpackedFile], name: str
    ) -> None:
        """Python runs a ``.pth`` file, ``sitecustomize`` or a cached module, so none may be added."""
        planted = tmp_path / "site" / name
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_bytes(b"import os\n")
        assert f"{name} is not a file the wheels hold" in unpacked_problems(tmp_path / "site", unpacked)

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
    @pytest.mark.parametrize(("name", "mode"), [("pkg", 0o757), ("pkg/__init__.py", 0o666)])
    def test_a_file_or_folder_another_user_can_change_is_a_problem(
        self, tmp_path: Path, unpacked: dict[str, UnpackedFile], name: str, mode: int
    ) -> None:
        (tmp_path / "site" / name).chmod(mode)
        assert f"{name} can be changed by another user" in unpacked_problems(tmp_path / "site", unpacked)

    def test_a_changed_file_is_a_problem(self, tmp_path: Path, unpacked: dict[str, UnpackedFile]) -> None:
        (tmp_path / "site" / "pkg" / "__init__.py").write_bytes(b"VALUE = 2\n")
        assert unpacked_problems(tmp_path / "site", unpacked) == ["pkg/__init__.py has changed since it was unpacked"]

    def test_a_missing_file_is_a_problem(self, tmp_path: Path, unpacked: dict[str, UnpackedFile]) -> None:
        (tmp_path / "site" / "pkg" / "__init__.py").unlink()
        assert unpacked_problems(tmp_path / "site", unpacked) == ["pkg/__init__.py is missing"]

    @pytest.mark.skipif(sys.platform == "win32", reason="creating a link needs a privilege on Windows")
    def test_a_link_is_a_problem(self, tmp_path: Path, unpacked: dict[str, UnpackedFile]) -> None:
        os.symlink("/etc/passwd", tmp_path / "site" / "pkg" / "link")
        assert unpacked_problems(tmp_path / "site", unpacked) == ["pkg/link is a link"]

    def test_a_folder_no_file_needs_is_a_problem(self, tmp_path: Path, unpacked: dict[str, UnpackedFile]) -> None:
        (tmp_path / "site" / "pkg" / "__pycache__").mkdir()
        assert unpacked_problems(tmp_path / "site", unpacked) == [
            "pkg/__pycache__ is a folder no file of the wheels needs"
        ]

    @pytest.mark.skipif(
        sys.platform == "win32" or os.geteuid() == 0, reason="a folder's list permission is a POSIX notion root ignores"
    )
    def test_a_folder_that_cannot_be_listed_is_a_problem_never_skipped(
        self, tmp_path: Path, unpacked: dict[str, UnpackedFile]
    ) -> None:
        hidden = tmp_path / "site" / "pkg"
        hidden.chmod(0o111)
        try:
            problems = unpacked_problems(tmp_path / "site", unpacked)
        finally:
            hidden.chmod(0o700)
        assert any("cannot be read" in problem for problem in problems)

    @pytest.mark.skipif(sys.platform == "win32", reason="creating a link needs a privilege on Windows")
    def test_a_folder_that_is_a_link_is_a_problem(self, tmp_path: Path, unpacked: dict[str, UnpackedFile]) -> None:
        os.symlink(tmp_path / "site", tmp_path / "elsewhere")
        assert unpacked_problems(tmp_path / "elsewhere", unpacked) == [
            f"{tmp_path / 'elsewhere'} is not a plain folder that only its owner can change"
        ]

    @pytest.mark.skipif(sys.platform == "win32", reason="a named pipe is a POSIX notion")
    def test_a_named_pipe_is_a_problem(self, tmp_path: Path, unpacked: dict[str, UnpackedFile]) -> None:
        os.mkfifo(tmp_path / "site" / "pkg" / "pipe")
        assert unpacked_problems(tmp_path / "site", unpacked) == ["pkg/pipe is not a plain file or folder"]


def test_the_files_of_several_wheels_are_merged() -> None:
    first, second = UnpackedFile("a" * 64, 1), UnpackedFile("b" * 64, 2)
    assert merged_files([{"a.py": first}, {"b.py": second}]) == {"a.py": first, "b.py": second}


def test_a_file_two_wheels_give_is_refused_when_their_files_are_merged() -> None:
    file = UnpackedFile("a" * 64, 1)
    with pytest.raises(IntegrityError, match="Two wheels give the same file"):
        merged_files([{"pkg/__init__.py": file}, {"pkg/__init__.py": file}])
