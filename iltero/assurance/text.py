"""One check for text read from any tool's output, so every reader holds text to the same rule."""

from __future__ import annotations

from typing import Any, TypeGuard

from iltero_schemas.models.common.assertion import CONTROL_CHARACTERS
from iltero_schemas.models.common.size_limits import ADDRESS_MAX_LENGTH


def is_plain_text(value: Any, bound: int = ADDRESS_MAX_LENGTH) -> TypeGuard[str]:
    """Whether ``value`` is text within ``bound`` with no control character."""
    return isinstance(value, str) and 0 < len(value) <= bound and not CONTROL_CHARACTERS.search(value)
