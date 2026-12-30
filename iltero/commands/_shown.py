"""Printing a result that is already decided, so a stdout that closes meanwhile never hides a code that ranks higher."""

from __future__ import annotations

from collections.abc import Callable

from iltero.core.console import print_error
from iltero.core.exceptions import RecordNotSavedError
from iltero.core.exit_codes import ExitCode, highest


def shown(code: ExitCode, show: Callable[[], None]) -> ExitCode:
    """Run ``show``, which prints a result whose exit code is ``code``. Return the code the command exits with.

    When stdout closes while ``show`` prints, the CLI says so on stderr. The result was not saved (exit 7), and that
    code is ranked with ``code``, so an integrity failure or an invalid input still gives its own code.
    """
    try:
        show()
    except RecordNotSavedError as exc:
        print_error(exc.message)
        return highest([code, exc.code])
    return code
