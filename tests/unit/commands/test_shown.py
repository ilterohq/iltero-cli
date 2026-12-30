"""A result printed to a stdout that closes keeps the code that ranks higher: the stage's own, or 7."""

from __future__ import annotations

import pytest

from iltero.commands._shown import shown
from iltero.core.exceptions import RecordNotSavedError
from iltero.core.exit_codes import ExitCode


def _closed() -> None:
    raise RecordNotSavedError("the output stream was closed before the result was written")


@pytest.mark.parametrize(
    ("code", "exits"),
    [
        (ExitCode.INTEGRITY_FAILED, ExitCode.INTEGRITY_FAILED),
        (ExitCode.INVALID_INPUT, ExitCode.INVALID_INPUT),
        (ExitCode.ASSERTION_FAILED, ExitCode.RECORD_NOT_SAVED),
        (ExitCode.OK, ExitCode.RECORD_NOT_SAVED),
    ],
)
def test_a_closed_stdout_is_ranked_with_the_result_s_own_code(
    capsys: pytest.CaptureFixture[str], code: ExitCode, exits: ExitCode
) -> None:
    assert shown(code, _closed) == exits
    assert "the output stream was closed" in capsys.readouterr().err


def test_a_result_printed_whole_keeps_its_code() -> None:
    assert shown(ExitCode.COVERAGE_GAP, lambda: None) == ExitCode.COVERAGE_GAP
