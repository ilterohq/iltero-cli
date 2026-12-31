"""The Windows long-path prefix, decided by the platform given, so it is tested on every system."""

from __future__ import annotations

from pathlib import Path

import pytest

from iltero.core.long_paths import long_path, without_long_prefix


@pytest.mark.parametrize(
    ("folder", "platform", "expected"),
    [
        ("C:\\out", "win32", "\\\\?\\C:\\out"),
        ("\\\\server\\share\\out", "win32", "\\\\?\\UNC\\server\\share\\out"),
        ("\\\\?\\C:\\out", "win32", "\\\\?\\C:\\out"),
        ("/srv/a/" + "x" * 300, "linux", str(Path("/srv/a/" + "x" * 300))),
    ],
)
def test_the_long_path_prefix_is_used_only_on_windows(folder: str, platform: str, expected: str) -> None:
    assert str(long_path(Path(folder), platform=platform)) == expected


@pytest.mark.parametrize("folder", ["C:\\out\\a", "\\\\server\\share\\a"])
def test_a_message_shows_the_path_without_the_prefix(folder: str) -> None:
    written = f"cannot write {long_path(Path(folder), platform='win32')}: full"
    assert without_long_prefix(written) == f"cannot write {folder}: full"
