"""Which names a redacted list of records hid, read against the list it was redacted from.

Redaction keeps a list's positions, so a record's redacted copy sits where
the record did. A name the redacted copy no longer carries as text was
hidden; the raw name at that position is what may not be written down
anywhere else.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any


def hidden_names(
    redacted: Sequence[dict[str, Any]], raw: Sequence[dict[str, Any]], fields: Sequence[tuple[str, ...]]
) -> set[str]:
    """The raw values at ``fields`` that redaction hid in ``redacted``, which matches ``raw`` position by position.

    Each field is a path of keys into a record, such as ``("address",)``.
    """
    if len(redacted) != len(raw):
        raise ValueError("a redacted list keeps the length of the list it was redacted from")
    return {
        named
        for kept, original in zip(redacted, raw, strict=True)
        for field in fields
        if isinstance(named := _at(original, field), str) and not isinstance(_at(kept, field), str)
    }


def _at(record: Any, path: tuple[str, ...]) -> Any:
    """The value at ``path`` in ``record``, or ``None`` when a key on the way is missing."""
    for key in path:
        if not isinstance(record, dict):
            return None
        record = record.get(key)
    return record
