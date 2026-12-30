"""A file the pipeline gave the CLI: its path, its bytes and their digest, read once.

The CLI reads each file once and digests those bytes, so every check and every copy works on the same bytes. An
image build keeps them as they were given. An image deployment keeps a redacted copy.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from iltero_schemas.canonical import digest

from iltero.assurance.adapters._io import parse_json
from iltero.core.fs import read_capped


@dataclass(frozen=True, repr=False)
class GivenFile:
    """A file the pipeline gave: where it was, its bytes, their digest and its type."""

    path: Path
    data: bytes
    digest: str
    media_type: str


@dataclass(frozen=True, repr=False)
class GivenJson:
    """A JSON file the pipeline gave, and the document it holds."""

    file: GivenFile
    document: Any


def read_given_json(path: Path, *, max_bytes: int) -> tuple[bytes, Any]:
    """The bytes of ``path`` and the JSON document they hold, read once under the usual guards."""
    data = read_capped(path, max_bytes)
    return data, parse_json(data, str(path), markers_allowed=False)


def given_file(path: Path, data: bytes, media_type: str) -> GivenFile:
    """``data``, read from ``path``, as a file the record keeps with its type."""
    return GivenFile(path=path, data=data, digest=digest(data), media_type=media_type)
