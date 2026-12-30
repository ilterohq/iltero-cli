"""Reading a tool's JSON output file under the same guards as every other input."""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from iltero_schemas.canonical import digest
from iltero_schemas.models.common.assertion import CONTROL_CHARACTERS
from iltero_schemas.models.common.fields import IDENTIFIER_MAX_LENGTH

from iltero.core.exceptions import InvalidInputError
from iltero.core.fs import read_capped
from iltero.core.strict_json import DuplicateKeyError, strict_loads

# Deeper than any tool output we read; a document past it is refused, never a crash.
MAX_DEPTH = 256
# Keys the redaction writes to say a value was hidden or is not known; input may not use them.
RESERVED_KEYS = frozenset({"__redacted", "__unknown"})


@dataclass(frozen=True)
class LoadedJson:
    """A parsed JSON object and the digest of the exact bytes it was parsed from."""

    document: dict[str, Any]
    digest: str


@dataclass(frozen=True)
class LoadedReport:
    """The same for a scanner report, which may be a list of reports at the top level.

    Kept apart from ``LoadedJson`` rather than merged: every other reader
    indexes an object, and widening one type to serve both would take that
    guarantee away from all of them.
    """

    document: dict[str, Any] | list[Any]
    digest: str


def mapping(value: Any, what: str) -> dict[str, Any]:
    """``value`` as an object, or an input error naming where it was expected."""
    if not isinstance(value, dict):
        raise InvalidInputError(f"{what}: This value is not an object.")
    return value


def text(entry: dict[str, Any], key: str, what: str) -> str | None:
    """``entry[key]`` as a string, absent as ``None``, anything else an input error naming the key."""
    value = entry.get(key)
    if value is None or isinstance(value, str):
        return value
    raise InvalidInputError(f"{what}.{key}: This value is not a string.")


def inspect(value: Any) -> tuple[int, bool]:
    """Nesting depth of a decoded document and whether it uses a reserved key, counted without recursion."""
    deepest = 0
    reserved = False
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            reserved = reserved or not RESERVED_KEYS.isdisjoint(node)
            children: Iterable[Any] = node.values()
        elif isinstance(node, list):
            children = node
        else:
            continue
        deepest = max(deepest, depth)
        stack.extend((child, depth + 1) for child in children)
    return deepest, reserved


def parse_json(data: bytes, what: str, *, markers_allowed: bool) -> Any:
    """``data`` decoded under the guards for encoding, depth, markers, NaN and keys given twice.

    ``what`` names the input in a problem, never its content.
    """
    try:
        document = strict_loads(data)
    except DuplicateKeyError as exc:
        raise InvalidInputError(f"{what}: A key appears twice in one object.") from exc
    except UnicodeDecodeError as exc:
        raise InvalidInputError(f"{what}: This is not UTF-8 text ({exc.reason} at byte {exc.start}).") from exc
    except RecursionError as exc:
        raise InvalidInputError(f"{what}: The JSON is nested too deep.") from exc
    except json.JSONDecodeError as exc:
        raise InvalidInputError(f"{what}: This is not valid JSON (line {exc.lineno}, column {exc.colno}).") from exc
    except ValueError as exc:
        raise InvalidInputError(f"{what}: {exc}") from exc
    check_shape(document, what, markers_allowed=markers_allowed)
    return document


def _parse(path: Path, max_bytes: int, markers_allowed: bool) -> tuple[Any, str]:
    """The guards every tool's output is read under: size, then those of ``parse_json``."""
    data = read_capped(path, max_bytes)
    return parse_json(data, str(path), markers_allowed=markers_allowed), digest(data)


def check_shape(document: Any, what: str, *, markers_allowed: bool = False) -> None:
    """Refuse a decoded document nested past ``MAX_DEPTH`` or, unless allowed, using a marker key."""
    depth, reserved = inspect(document)
    if depth > MAX_DEPTH:
        raise InvalidInputError(f"{what}: The JSON is nested deeper than {MAX_DEPTH} levels.")
    if reserved and not markers_allowed:
        raise InvalidInputError(f"{what}: This uses a key reserved for redaction markers.")


def load_json(
    path: Path, *, max_bytes: int, required_keys: Iterable[str] = (), markers_allowed: bool = False
) -> LoadedJson:
    """Read ``path`` as one JSON object of at most ``max_bytes``; a problem names the file, never its content.

    A tool's own output may not use the marker keys — they are how redaction
    says a value was hidden, and input must not be able to fake one. A record
    this CLI wrote is read with ``markers_allowed``: it says what was hidden,
    so it legitimately carries them.
    """
    document, file_digest = _parse(path, max_bytes, markers_allowed)
    if not isinstance(document, dict):
        raise InvalidInputError(f"{path}: The top level must be a JSON object.")
    missing = [key for key in required_keys if key not in document]
    if missing:
        raise InvalidInputError(f"{path}: The file is missing {', '.join(missing)}.")
    return LoadedJson(document, file_digest)


def load_report(path: Path, *, max_bytes: int) -> LoadedReport:
    """Read ``path`` under the same guards, accepting a list at the top level.

    A scanner that ran several frameworks writes one report per framework in
    a list where a single run writes one object; both are the same tool
    saying the same kind of thing.
    """
    document, file_digest = _parse(path, max_bytes, markers_allowed=False)
    if not isinstance(document, dict | list):
        raise InvalidInputError(f"{path}: The top level must be a JSON object or a list of them.")
    return LoadedReport(document, file_digest)


# The longest of a tool's own strings this CLI keeps. Past it, the value is not usable as evidence about one check.
MAX_FIELD_CHARS = 1024


def usable_version(value: str) -> bool:
    """Whether a version the tool wrote is one a record can carry: plain text, within the contract's bound.

    A version a record cannot hold is a bad input. The CLI refuses it while it
    reads the file, not several layers later, after everything was evaluated.
    """
    return len(value) <= IDENTIFIER_MAX_LENGTH and not CONTROL_CHARACTERS.search(value)
