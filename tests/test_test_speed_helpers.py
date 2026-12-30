"""The helpers that keep the suite fast: no file sync, one signed bundle per input, one committed repository per
content."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from tests.conftest import git_project
from tests.unit.cloud.signing import SOURCES, signed


def _closed_descriptor() -> int:
    descriptor = os.open(os.devnull, os.O_RDONLY)
    os.close(descriptor)
    return descriptor


def _head(repository: Path) -> str:
    done = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repository, capture_output=True, text=True, check=True)
    return done.stdout.strip()


def test_file_sync_is_skipped_by_default() -> None:
    os.fsync(_closed_descriptor())  # the real call refuses a descriptor that is not open


@pytest.mark.real_fsync
def test_the_real_file_sync_is_kept_for_a_test_that_asks_for_it() -> None:
    with pytest.raises(OSError):
        os.fsync(_closed_descriptor())


def test_a_bundle_is_made_once_and_each_caller_gets_its_own_copy() -> None:
    first, second = signed(SOURCES[:2]), signed(SOURCES[:2])
    # Equal only because the cached bundle is reused. Two fresh random signatures would differ.
    assert first == second and first is not second
    first.assertions.clear()
    assert signed(SOURCES[:2]).assertions


def test_a_committed_repository_is_copied_and_each_copy_is_independent(tmp_path: Path) -> None:
    one = git_project(tmp_path / "one")
    two = git_project(tmp_path / "two")
    (one / "extra.txt").write_text("only here", encoding="utf-8")
    assert not (two / "extra.txt").exists()
    status = subprocess.run(["git", "status", "--porcelain"], cwd=two, capture_output=True, text=True, check=True)
    assert status.stdout == ""
    log = subprocess.run(["git", "log", "--format=%s"], cwd=two, capture_output=True, text=True, check=True)
    assert log.stdout.split() == ["one"]
    head_before = _head(two)
    (one / "extra.txt").write_text("only here", encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=one, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "two"],
        cwd=one,
        check=True,
        capture_output=True,
    )
    assert _head(two) == head_before != _head(one)


def test_repositories_with_different_content_are_not_shared(tmp_path: Path) -> None:
    plain = git_project(tmp_path / "a")
    linked = git_project(tmp_path / "b", linked=True)
    assert (plain / ".iltero" / "config.yml").read_text("utf-8") != (linked / ".iltero" / "config.yml").read_text(
        "utf-8"
    )
