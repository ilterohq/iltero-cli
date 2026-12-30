"""Whether this CLI is recent enough for a run. The server names the oldest version of the CLI a run allows."""

from __future__ import annotations

import re
from typing import Any

from iltero_schemas.models.common.assertion import VERSION_MAX_LENGTH, VERSION_PATTERN

from iltero.core.exceptions import EvaluatorError
from iltero.version import __version__

# The leading three numbers of a version, and whether it is a release: nothing follows them but local build data.
# A version without them, such as a source build's, is too old. A pre-release ranks below its release.
_VERSION_NUMBERS = re.compile(r"(\d+)\.(\d+)\.(\d+)")
_RELEASE = re.compile(r"\d+\.\d+\.\d+(\+.*)?")


def refuse_an_older_cli(minimum: str) -> None:
    """Raise when this CLI is older than ``minimum``."""
    if _numbers(__version__) < _numbers(minimum):
        raise EvaluatorError(
            f"This CLI is version {__version__}, and the run requires at least {minimum}. Upgrade the CLI."
        )


def refuse_an_older_cli_in_token_answer(document: Any) -> None:
    """Raise when this CLI is older than the minimum version the run settings of a token answer name.

    ``document`` is the answer before its model reads it. A later server may send settings an older CLI does not
    know, and its user must then read that the CLI is too old, not that the answer is malformed. An answer that names
    no readable version is left for its model to judge.
    """
    settings = document.get("run_settings") if isinstance(document, dict) else None
    minimum = settings.get("minimum_cli_version") if isinstance(settings, dict) else None
    if (
        isinstance(minimum, str)
        and len(minimum) <= VERSION_MAX_LENGTH
        and re.fullmatch(VERSION_PATTERN, minimum) is not None
    ):
        refuse_an_older_cli(minimum)


def _numbers(version: str) -> tuple[int, int, int, int]:
    """``version`` as numbers to compare: its three leading numbers, then 1 for a release and 0 for a pre-release."""
    match = _VERSION_NUMBERS.match(version)
    if match is None:
        return (0, 0, 0, 0)
    return (int(match[1]), int(match[2]), int(match[3]), 1 if _RELEASE.fullmatch(version) else 0)
