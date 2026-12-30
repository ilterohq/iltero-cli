"""Where Windows state may live, and what another user could have written."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from iltero.core import fs
from iltero.core.exceptions import UsageError


@pytest.fixture
def home(isolated_home: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The shared private home, with a Windows-style profile directory inside it."""
    monkeypatch.setenv("LOCALAPPDATA", str(isolated_home / "AppData" / "Local"))
    (isolated_home / "AppData" / "Local").mkdir(parents=True)
    return isolated_home


class TestDefaults:
    def test_defaults_live_under_the_profile(self, home: Path) -> None:
        app = home / "AppData" / "Local" / "iltero" if sys.platform == "win32" else home / ".iltero"
        assert fs.default_scratch_dir() == app / "scratch"

    def test_hardening_is_named_per_platform(self) -> None:
        assert fs.platform_hardening() == ("windows_profile_acl" if sys.platform == "win32" else "posix")

    def test_windows_uses_localappdata_then_the_profile(self, home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(fs, "_IS_WINDOWS", True)
        assert fs.default_scratch_dir() == home / "AppData" / "Local" / "iltero" / "scratch"
        monkeypatch.delenv("LOCALAPPDATA")
        assert fs.default_scratch_dir() == home / "AppData" / "Local" / "iltero" / "scratch"

    def test_unknown_home_is_a_usage_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def no_home(cls: type[Path]) -> Path:
            raise RuntimeError("Could not determine home directory.")

        monkeypatch.setattr(Path, "home", classmethod(no_home))
        monkeypatch.setattr(fs, "_IS_WINDOWS", False)
        with pytest.raises(UsageError, match="home directory"):
            fs.default_scratch_dir()


# Windows keeps no POSIX permission bits: a scratch directory is private because it lies in the user's
# profile and takes the profile's access list. These are the groups that list must never let in.
_BROAD_GROUPS = ("Everyone", "BUILTIN\\Users", "NT AUTHORITY\\Authenticated Users")


@pytest.mark.skipif(sys.platform != "win32", reason="checks the Windows access list of the profile")
def test_a_scratch_directory_in_the_profile_is_not_open_to_other_users(home: Path) -> None:
    state = fs.resolve_scratch_dir(None, None, workspace=home / "repo", allow_scratch_in_working_tree=False)
    listing = subprocess.run(["icacls", str(state)], capture_output=True, text=True, check=True).stdout
    assert not [group for group in _BROAD_GROUPS if group.lower() in listing.lower()], listing


@pytest.mark.parametrize("value", ["relative\\app-data", "\\\\host\\share\\app-data", "//host/share/app-data"])
def test_a_local_app_data_that_is_relative_or_on_the_network_is_refused(
    home: Path, value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``LOCALAPPDATA`` decides where Windows state may live, so only an absolute local path is accepted."""
    monkeypatch.setattr(fs, "_IS_WINDOWS", True)
    monkeypatch.setenv("LOCALAPPDATA", value)
    with pytest.raises(UsageError, match="LOCALAPPDATA must be an absolute local path"):
        fs.default_scratch_dir()


def test_an_absolute_local_app_data_is_where_windows_state_lives(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fs, "_IS_WINDOWS", True)
    assert fs.default_scratch_dir() == (home / "AppData" / "Local").resolve() / "iltero" / "scratch"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX ownership; Windows relies on the profile access list")
def test_what_another_user_could_have_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Theirs, or open to every user, could have been written by them; root's and a private group's could not."""
    path = tmp_path / "file"
    path.write_text("x")
    path.chmod(0o664)
    st = os.lstat(path)
    assert not fs.writable_by_another_user(st)
    monkeypatch.setattr(fs, "_current_uid", lambda: st.st_uid + 1)
    assert fs.writable_by_another_user(st)
    assert not fs.writable_by_another_user(os.lstat("/"))  # owned by root
    path.chmod(0o666)
    monkeypatch.setattr(fs, "_current_uid", lambda: st.st_uid)
    assert fs.writable_by_another_user(os.lstat(path))


@pytest.mark.parametrize("value", ["\\/host/share", "/\\host\\share", "\\\\?\\UNC\\host\\share"])
def test_a_network_path_written_with_mixed_slashes_is_refused(
    home: Path, value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fs, "_IS_WINDOWS", True)
    monkeypatch.setenv("LOCALAPPDATA", value)
    with pytest.raises(UsageError, match="LOCALAPPDATA must be an absolute local path"):
        fs.default_scratch_dir()


def test_an_empty_local_app_data_counts_as_unset(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fs, "_IS_WINDOWS", True)
    monkeypatch.setenv("LOCALAPPDATA", "")
    assert fs.default_scratch_dir() == (home / "AppData" / "Local").resolve() / "iltero" / "scratch"


@pytest.mark.parametrize(
    ("path", "network"),
    [
        ("\\\\host\\share", True),
        ("//host/share", True),
        ("\\/host/share", True),
        ("/\\host\\share", True),
        ("\\\\?\\UNC\\host\\share", True),
        ("\\\\?\\C:\\Users", True),
        ("D:\\data\\iltero", False),
        ("/srv/project", False),
    ],
)
def test_which_paths_windows_reads_as_network_paths(path: str, network: bool) -> None:
    """Every spelling of a network path counts, and so does an extended ``\\\\?\\`` path, which is refused too."""
    assert fs._on_the_network(path) is network


# The user id these tests run as, which owns what ``_stat`` describes unless told otherwise.
ME = 1000
SOMEONE_ELSE = 1001
ROOT = 0


def _stat(mode: int, uid: int = ME) -> os.stat_result:
    """A built ``stat`` result with ``mode`` and owner ``uid``, so the rules are shown whoever runs the test."""
    return os.stat_result((mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))


PROGRAM = _stat(0o100755)
FOLDER = _stat(0o040755)


@pytest.fixture
def as_me(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fs, "_IS_WINDOWS", False)
    monkeypatch.setattr(fs, "_current_uid", lambda: ME)


@pytest.mark.usefixtures("as_me")
def test_a_program_only_this_user_can_change_is_not_replaceable() -> None:
    assert not fs.program_replaceable_by_another_user(PROGRAM, FOLDER)


@pytest.mark.usefixtures("as_me")
def test_a_program_and_folder_root_owns_are_not_replaceable() -> None:
    assert not fs.program_replaceable_by_another_user(_stat(0o100755, ROOT), _stat(0o040755, ROOT))


@pytest.mark.usefixtures("as_me")
def test_a_program_another_user_owns_is_replaceable() -> None:
    assert fs.program_replaceable_by_another_user(_stat(0o100755, SOMEONE_ELSE), FOLDER)


@pytest.mark.usefixtures("as_me")
def test_a_program_in_a_folder_another_user_owns_is_replaceable() -> None:
    assert fs.program_replaceable_by_another_user(PROGRAM, _stat(0o040755, SOMEONE_ELSE))


@pytest.mark.usefixtures("as_me")
@pytest.mark.parametrize("mode", [0o100775, 0o100757], ids=["a group", "every user"])
def test_a_program_others_may_write_to_is_replaceable(mode: int) -> None:
    assert fs.program_replaceable_by_another_user(_stat(mode), FOLDER)


@pytest.mark.usefixtures("as_me")
@pytest.mark.parametrize("mode", [0o040775, 0o040777], ids=["a group", "every user"])
def test_a_program_in_a_folder_others_may_write_to_is_replaceable(mode: int) -> None:
    assert fs.program_replaceable_by_another_user(PROGRAM, _stat(mode))


@pytest.mark.usefixtures("as_me")
def test_a_program_in_a_sticky_folder_others_may_write_to_is_not_replaceable() -> None:
    """In a sticky folder, no user may replace an entry another user owns."""
    assert not fs.program_replaceable_by_another_user(PROGRAM, _stat(0o041777))


def test_on_windows_no_program_is_held_to_its_owner_or_modes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fs, "_IS_WINDOWS", True)
    assert not fs.program_replaceable_by_another_user(_stat(0o100777, SOMEONE_ELSE), _stat(0o040777, SOMEONE_ELSE))
