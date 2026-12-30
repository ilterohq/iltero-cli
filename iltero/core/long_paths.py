"""Reaching files whose full path is longer than Windows takes without a prefix."""

from __future__ import annotations

import ntpath
from pathlib import Path
from typing import Final

LONG_PATH_PREFIX: Final = "\\\\?\\"
_NETWORK_PREFIX: Final = f"{LONG_PATH_PREFIX}UNC\\"


def long_path(folder: Path, *, platform: str) -> Path:
    """``folder`` written so that Windows reaches any path below it. Elsewhere ``folder`` is returned as it is.

    A file kept in storage is named by up to 316 characters below its folder, more than Windows takes without the
    long-path prefix, so the prefix is always used there.
    """
    if platform != "win32" or str(folder).startswith(LONG_PATH_PREFIX):
        return folder
    written = ntpath.abspath(str(folder))
    if written.startswith("\\\\"):
        return Path(f"{_NETWORK_PREFIX}{written[2:]}")
    return Path(f"{LONG_PATH_PREFIX}{written}")


def without_long_prefix(text: str) -> str:
    """``text`` with every path written as the user knows it, without the long-path prefix."""
    return text.replace(_NETWORK_PREFIX, "\\\\").replace(LONG_PATH_PREFIX, "")
