"""Refusing a request body that the server would refuse for its size, before the CLI sends it."""

from __future__ import annotations

from iltero.core.exceptions import InvalidInputError


def check_request_size(purpose: str, content: bytes, cap: int | None) -> None:
    """Raise ``InvalidInputError`` when ``content`` is larger than ``cap`` bytes. ``None`` means no known limit.

    The message gives the sizes only. It never holds any of the content.
    """
    if cap is not None and len(content) > cap:
        raise InvalidInputError(
            f"While {purpose}, the request is {len(content)} bytes, and the server accepts at most {cap} bytes."
        )
