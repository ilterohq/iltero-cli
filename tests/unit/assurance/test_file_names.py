"""A record names a file it was handed by the file's name alone, and refuses a name the contract cannot hold."""

from __future__ import annotations

from pathlib import Path

import pytest

from iltero.assurance.file_names import recorded_file_name
from iltero.core.exceptions import UsageError


def test_the_record_keeps_the_name_and_drops_the_directories() -> None:
    assert recorded_file_name(Path("runner") / "work" / "tfplan", "--saved-plan") == "tfplan"


@pytest.mark.parametrize(
    ("name", "problem"),
    [
        ("plan:1", "a file name without its directories"),
        ("plan\u22151", "a file name without its directories"),
        ("..", "a file name without its directories"),
        ("p" * 256, "at most 255 bytes"),
    ],
    ids=["colon", "look-alike slash", "only dots", "too long"],
)
def test_a_name_the_record_cannot_hold_is_refused_and_says_which_file(name: str, problem: str) -> None:
    with pytest.raises(UsageError, match=f"--saved-plan .*A record cannot name this file \\(must be {problem}\\)"):
        recorded_file_name(Path("work") / name, "--saved-plan")
