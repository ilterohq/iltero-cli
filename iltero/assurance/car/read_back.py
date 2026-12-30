"""Whether a record is written as the contract writes it.

The contract writes every field of a record, null when it has no value. A
field left out reads differently from a field written as null, so the CLI
writes a record only in that one form, and ``record verify`` reports any other.
"""

from __future__ import annotations

from typing import Any

from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.car import CAR


def first_difference(car: CAR, document: dict[str, Any]) -> str | None:
    """The first field at which ``document`` differs from how the contract writes ``car``; ``None`` when none does.

    The record itself is named by an empty path.
    """
    written = car.model_dump(mode="json", by_alias=True)
    if canonical_bytes(written) == canonical_bytes(document):
        return None
    return _first(written, document, "") or ""


def _first(written: Any, document: Any, path: str) -> str | None:
    if isinstance(written, dict) and isinstance(document, dict):
        for key in [*written, *(key for key in document if key not in written)]:
            where = f"{path}.{key}" if path else str(key)
            found = where if key not in written or key not in document else _first(written[key], document[key], where)
            if found is not None:
                return found
        return None
    if isinstance(written, list) and isinstance(document, list) and len(written) == len(document):
        for position, (left, right) in enumerate(zip(written, document, strict=True)):
            found = _first(left, right, f"{path}[{position}]")
            if found is not None:
                return found
        return None
    return None if written == document else path
