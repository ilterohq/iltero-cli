"""The cache rules every pinned scanner shares."""

from __future__ import annotations

from pathlib import Path

import pytest

from iltero.assurance.scanners.pinned.scanner import (
    build_into_cache,
    install_folder,
    refuse_changed,
    require_installed,
)
from iltero.core.exceptions import EvaluatorError, IntegrityError


def _cache(tmp_path: Path) -> Path:
    cache = tmp_path / "cache"
    cache.mkdir(mode=0o700)
    return cache


def test_a_folder_another_job_put_in_place_first_is_kept(tmp_path: Path) -> None:
    cache = _cache(tmp_path)
    final = install_folder(cache, "trivy", "a" * 64)

    def fill(staging: Path) -> None:
        # Another job finishes first, while this one is still building.
        build_into_cache(cache, final, "trivy", lambda other: (other / "theirs").write_bytes(b"1"))
        (staging / "ours").write_bytes(b"2")

    build_into_cache(cache, final, "trivy", fill)
    assert [p.name for p in final.iterdir()] == ["theirs"]
    assert [p.name for p in final.parent.iterdir()] == [final.name]


def test_a_failed_build_leaves_nothing_in_the_cache(tmp_path: Path) -> None:
    cache = _cache(tmp_path)
    final = install_folder(cache, "trivy", "a" * 64)

    def fill(staging: Path) -> None:
        raise IntegrityError("refused")

    with pytest.raises(IntegrityError):
        build_into_cache(cache, final, "trivy", fill)
    assert list(final.parent.iterdir()) == []


def test_a_missing_cache_means_the_scanner_is_not_installed(tmp_path: Path) -> None:
    cache = tmp_path / "absent"
    with pytest.raises(EvaluatorError, match="not installed"):
        require_installed(cache, install_folder(cache, "trivy", "a" * 64), "the pinned Trivy", "trivy")


def test_a_file_in_place_of_a_cache_folder_is_refused(tmp_path: Path) -> None:
    cache = _cache(tmp_path)
    (cache / "scanners").write_bytes(b"")
    with pytest.raises(IntegrityError, match="not a plain folder"):
        require_installed(cache, install_folder(cache, "trivy", "a" * 64), "the pinned Trivy", "trivy")


def test_a_long_cache_path_keeps_what_to_do_in_the_refusal() -> None:
    """The differences come after what to do, so the length cap on a message cuts them first."""
    final = Path("/" + "deep/" * 40 + "checkov")
    with pytest.raises(IntegrityError) as raised:
        refuse_changed(final, "the pinned Checkov", "checkov", ["wheel digest mismatch: " + "0" * 300])
    message = raised.value.message
    assert message.count(str(final)) == 1
    assert "remove that folder and run `iltero scanners install --change-type iac --stage plan` again." in message
    assert "again. It differs in these ways: wheel digest mismatch" in message
