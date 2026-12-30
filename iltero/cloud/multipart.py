"""Writing a multipart body, byte by byte, so the CLI knows exactly what it sends and can digest it.

The body holds one part for each document, in the order given. Every part has two header lines, a name and a media
type of JSON, and no file name. The body ends with one closing delimiter and one line break, and has nothing before the
first delimiter or after the closing one. The CLI writes it itself, never with a library, so that nothing is added to
the bytes it digests.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from iltero.core.exceptions import InvalidInputError

# How many random bytes the boundary is made of. The boundary is written as twice as many hexadecimal digits.
BOUNDARY_RANDOM_BYTES: Final = 16
# The media type of every part, and of the whole body, without the boundary.
PART_MEDIA_TYPE: Final = "application/json"
BODY_MEDIA_TYPE: Final = "multipart/form-data"
_LINE_END: Final = b"\r\n"
# A part's name is printable ASCII with no quotation mark and no backslash, so it needs no quoting in its header.
_PLAIN_NAME: Final = re.compile(r"[\x20-\x21\x23-\x5b\x5d-\x7e]+")


@dataclass(frozen=True)
class MultipartLimits:
    """The most parts one body may hold, the record included, and the most bytes."""

    max_parts: int
    max_body_bytes: int


@dataclass(frozen=True)
class MultipartBody:
    """The bytes of a multipart body, and the ``Content-Type`` header value that names its boundary."""

    content: bytes
    content_type: str


def build_multipart(
    parts: Sequence[tuple[str, bytes]], limits: MultipartLimits, *, boundary: str | None = None
) -> MultipartBody:
    """The body of ``parts``, each a name and the document's bytes, written in the order given.

    Raise ``InvalidInputError`` when there are more parts, or the body would be larger, than ``limits`` allow.
    ``boundary`` is for tests. Otherwise a random one is made that no part holds.
    """
    if not parts or len(parts) > limits.max_parts:
        raise InvalidInputError(
            f"The request would hold {len(parts)} parts, and the server accepts 1 to {limits.max_parts}."
        )
    for name, _ in parts:
        if _PLAIN_NAME.fullmatch(name) is None:
            raise InvalidInputError("A part of the request has a name that is not plain text.")
    chosen = boundary if boundary is not None else _unused_boundary([content for _, content in parts])
    delimiter = f"--{chosen}".encode("ascii")
    chunks: list[bytes] = []
    for name, content in parts:
        headers = f'Content-Disposition: form-data; name="{name}"\r\nContent-Type: {PART_MEDIA_TYPE}\r\n\r\n'
        chunks += [delimiter, _LINE_END, headers.encode("ascii"), content, _LINE_END]
    chunks += [delimiter, b"--", _LINE_END]
    body = b"".join(chunks)
    if len(body) > limits.max_body_bytes:
        raise InvalidInputError(
            f"The request would be {len(body)} bytes, and the server accepts at most {limits.max_body_bytes} bytes."
        )
    return MultipartBody(body, f"{BODY_MEDIA_TYPE}; boundary={chosen}")


def _unused_boundary(documents: Sequence[bytes]) -> str:
    """A random boundary that none of ``documents`` holds."""
    while True:
        boundary = secrets.token_hex(BOUNDARY_RANDOM_BYTES)
        if not any(boundary.encode("ascii") in document for document in documents):
            return boundary
