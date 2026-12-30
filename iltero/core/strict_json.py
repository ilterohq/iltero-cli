"""Hooks that make Python's JSON reader strict.

Python's reader keeps the last value when an object repeats a key, and it
accepts ``NaN`` and ``Infinity``. Other readers of the same bytes may keep
the first value, or refuse them. The CLI refuses both, so every reader sees
one meaning.
"""

from __future__ import annotations

import json
from typing import Any


class DuplicateKeyError(Exception):
    """A JSON object names one key twice. Not a ``ValueError``: it is refused, never counted as unreadable."""


def unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """``json.loads``' ``object_pairs_hook``: a key given twice means whatever the last parser to read it says."""
    document = dict(pairs)
    if len(document) != len(pairs):
        raise DuplicateKeyError
    return document


def refuse_constant(name: str) -> Any:
    """``json.loads``' ``parse_constant``: NaN and Infinity are not JSON."""
    raise ValueError("NaN and Infinity are not JSON")


def strict_loads(data: bytes) -> Any:
    """Parse UTF-8 JSON strictly.

    Raises ``DuplicateKeyError`` for a key given twice. Raises ``ValueError``
    (``json.JSONDecodeError`` among them) for text that is not JSON, or for
    NaN and Infinity. Raises ``UnicodeDecodeError`` for bytes that are not
    UTF-8, and ``RecursionError`` for nesting too deep to parse.
    """
    return json.loads(data.decode("utf-8"), parse_constant=refuse_constant, object_pairs_hook=unique_keys)
