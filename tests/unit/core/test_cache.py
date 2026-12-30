"""Putting a folder into a cache in one step."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest

from iltero.core import cache as cache_module
from iltero.core.cache import STAGING_PREFIX, chosen_cache_dir, create_cache_dir, discard, publish, staging_folder
from iltero.core.exceptions import IntegrityError, RecordNotSavedError, UsageError


@pytest.fixture
def base(tmp_path: Path) -> Path:
    folder = tmp_path / "cache"
    folder.mkdir(mode=0o700)
    return folder


def test_a_staging_folder_is_private_and_beside_its_final_place(base: Path) -> None:
    staging = staging_folder(base / "scanners" / "trivy" / "key", base=base)
    assert staging.parent == base / "scanners" / "trivy"
    assert staging.name.startswith(STAGING_PREFIX)
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(staging).st_mode) == 0o700


def test_a_finished_folder_is_put_in_place_whole(base: Path) -> None:
    final = base / "scanners" / "trivy" / "key"
    staging = staging_folder(final, base=base)
    (staging / "trivy").write_bytes(b"program")
    assert publish(staging, final) is True
    assert (final / "trivy").read_bytes() == b"program"
    assert not staging.exists()


def test_a_folder_another_job_put_first_is_kept_and_this_copy_removed(base: Path) -> None:
    final = base / "scanners" / "trivy" / "key"
    first = staging_folder(final, base=base)
    (first / "trivy").write_bytes(b"first")
    second = staging_folder(final, base=base)
    (second / "trivy").write_bytes(b"second")
    assert publish(first, final) is True
    assert publish(second, final) is False
    assert (final / "trivy").read_bytes() == b"first"
    assert not second.exists()


def test_discarding_a_staging_folder_removes_it(base: Path) -> None:
    staging = staging_folder(base / "scanners" / "checkov" / "key", base=base)
    (staging / "partial").write_bytes(b"x")
    discard(staging)
    assert not staging.exists()


def test_a_rename_that_fails_with_nothing_at_the_final_place_is_a_cache_write_error(
    base: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    final = base / "scanners" / "trivy" / "key"
    staging = staging_folder(final, base=base)

    def refuse(source: object, target: object) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(os, "rename", refuse)
    with pytest.raises(RecordNotSavedError):
        publish(staging, final)
    assert not staging.exists()


@pytest.mark.skipif(sys.platform == "win32", reason="creating a link needs a privilege on Windows")
def test_a_link_planted_at_the_final_place_is_refused_and_never_followed(base: Path, tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "trivy").write_bytes(b"planted")
    final = base / "scanners" / "trivy" / "key"
    staging = staging_folder(final, base=base)
    os.symlink(elsewhere, final)
    with pytest.raises(IntegrityError, match="not a plain folder"):
        publish(staging, final)
    assert not staging.exists()


def test_the_cache_folder_is_the_setting_made_absolute(tmp_path: Path) -> None:
    assert chosen_cache_dir(tmp_path / "cache", repository=tmp_path / "repo") == tmp_path.resolve() / "cache"


def test_a_cache_folder_inside_the_repository_is_refused(tmp_path: Path) -> None:
    """The repository's own files could otherwise change what the CLI runs, from whatever folder of it a job runs in."""
    with pytest.raises(UsageError, match="inside the git repository"):
        chosen_cache_dir(tmp_path / "repo" / ".cache", repository=tmp_path / "repo")


@pytest.mark.skipif(sys.platform not in ("darwin", "win32"), reason="only macOS and Windows ignore case by default")
def test_a_cache_folder_inside_the_repository_is_refused_whatever_its_case(tmp_path: Path) -> None:
    with pytest.raises(UsageError, match="inside the git repository"):
        chosen_cache_dir(tmp_path / "REPO" / ".cache", repository=tmp_path / "repo")


def test_outside_a_repository_any_cache_folder_may_be_used(tmp_path: Path) -> None:
    """Run from a home folder, the default cache under it is accepted."""
    assert chosen_cache_dir(tmp_path / "cache", repository=None) == tmp_path.resolve() / "cache"


def test_on_windows_a_cache_folder_outside_the_user_profile_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The profile's permissions are what keep the cache private on Windows."""
    monkeypatch.setattr(cache_module.sys, "platform", "win32")
    monkeypatch.setattr(cache_module, "profile_root", lambda: tmp_path / "profile")
    with pytest.raises(UsageError, match="under the user profile"):
        chosen_cache_dir(tmp_path / "elsewhere" / "cache", repository=None)
    assert chosen_cache_dir(tmp_path / "profile" / "cache", repository=None).name == "cache"


@pytest.mark.skipif(sys.platform == "win32", reason="a symbolic link needs a privilege on Windows")
def test_the_cache_folder_itself_is_never_resolved_through_a_link(tmp_path: Path) -> None:
    """A link at the cache folder stays visible, so the check where the cache is used can refuse it."""
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "cache").symlink_to(tmp_path / "elsewhere", target_is_directory=True)
    assert chosen_cache_dir(tmp_path / "cache", repository=None).name == "cache"


def test_creating_the_cache_folder_makes_it_private(tmp_path: Path) -> None:
    cache = tmp_path.resolve() / "cache"
    create_cache_dir(cache, explicit=True)
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(cache).st_mode) == 0o700


@pytest.mark.skipif(sys.platform == "win32", reason="a symbolic link needs a privilege on Windows")
def test_a_cache_folder_that_is_a_link_stops_with_exit_9(tmp_path: Path) -> None:
    (tmp_path / "elsewhere").mkdir(mode=0o700)
    cache = tmp_path.resolve() / "cache"
    cache.symlink_to(tmp_path / "elsewhere", target_is_directory=True)
    with pytest.raises(IntegrityError, match="is a link"):
        create_cache_dir(cache, explicit=True)


def test_a_set_cache_folder_whose_parent_is_missing_is_refused(tmp_path: Path) -> None:
    with pytest.raises(UsageError, match="does not exist"):
        create_cache_dir(tmp_path.resolve() / "missing" / "cache", explicit=True)
