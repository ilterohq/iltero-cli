"""Reading fields of a Kubernetes object, as the API server returns it in JSON, after redaction.

Each helper names the file and the field when a value is missing, of the wrong
type, or hidden by redaction. The CLI then refuses the file rather than guess.
Kubernetes leaves a count out of an object's status when it is 0, so a count
that is missing reads as 0.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from iltero_schemas.redaction.common.apply import REDACTED_KEY

from iltero.core.exceptions import InvalidInputError


def _dotted(keys: Sequence[str | int]) -> str:
    return ".".join(str(key) for key in keys)


def _at(document: Any, keys: Sequence[str | int], path: Path) -> Any:
    """The value at ``keys`` in ``document``, or ``None`` when a key on the way is missing."""
    value = document
    for key in keys:
        if isinstance(key, int):
            value = value[key] if isinstance(value, list) and key < len(value) else None
        else:
            value = value.get(key) if isinstance(value, dict) else None
        if isinstance(value, dict) and value.get(REDACTED_KEY) is True:
            raise InvalidInputError(
                f"{path}: The redaction policy hides the value at {_dotted(keys)}, which the CLI requires. "
                "Allow its path in the redaction policy."
            )
    return value


def text(document: Any, keys: Sequence[str | int], path: Path) -> str:
    """The non-empty string at ``keys``."""
    value = _at(document, keys, path)
    if not isinstance(value, str) or not value:
        raise InvalidInputError(f"{path}: {_dotted(keys)} is not a non-empty string.")
    return value


def optional_text(document: Any, keys: Sequence[str | int], path: Path) -> str | None:
    """The string at ``keys``, or ``None`` when it is missing or empty."""
    value = _at(document, keys, path)
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise InvalidInputError(f"{path}: {_dotted(keys)} is not a string.")
    return value


def count(document: Any, keys: Sequence[str | int], path: Path, *, missing: int = 0) -> int:
    """The count at ``keys``. ``missing`` is what Kubernetes means when it leaves the field out."""
    value = _at(document, keys, path)
    if value is None:
        return missing
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise InvalidInputError(f"{path}: {_dotted(keys)} is not a count.")
    return value


def required_count(document: Any, keys: Sequence[str | int], path: Path) -> int:
    """The count at ``keys``, which Kubernetes always writes."""
    if _at(document, keys, path) is None:
        raise InvalidInputError(f"{path}: {_dotted(keys)} is missing.")
    return count(document, keys, path)


def flag(document: Any, keys: Sequence[str | int], path: Path) -> bool:
    """The boolean at ``keys``; Kubernetes leaves a false flag out."""
    value = _at(document, keys, path)
    if value is None:
        return False
    if not isinstance(value, bool):
        raise InvalidInputError(f"{path}: {_dotted(keys)} is not true or false.")
    return value


def items(document: Any, keys: Sequence[str | int], path: Path) -> list[dict[str, Any]]:
    """The list of objects at ``keys``; a missing list is empty."""
    value = _at(document, keys, path)
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise InvalidInputError(f"{path}: {_dotted(keys)} is not a list of objects.")
    return value


def mapping(document: Any, keys: Sequence[str | int], path: Path) -> dict[str, Any]:
    """The object at ``keys``; a missing object is empty."""
    value = _at(document, keys, path)
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise InvalidInputError(f"{path}: {_dotted(keys)} is not an object.")
    return value
