"""Every test file is collected: no folder that holds tests matches a pattern pytest skips."""

from __future__ import annotations

import fnmatch
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_no_folder_of_tests_is_skipped_by_pytest() -> None:
    patterns = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["pytest"]["ini_options"][
        "norecursedirs"
    ]
    folders = {path.parent for path in (ROOT / "tests").rglob("test_*.py")}
    skipped = sorted(
        str(folder.relative_to(ROOT))
        for folder in folders
        for part in folder.relative_to(ROOT).parts
        if any(fnmatch.fnmatch(part, pattern) for pattern in patterns)
    )
    assert skipped == []
