"""Reading a ``Retry-After`` header."""

from __future__ import annotations

import re
import time
from email.utils import parsedate_to_datetime

# A ``Retry-After`` given as a number of seconds.
_SECONDS = re.compile(r"[0-9]{1,6}")


def retry_after_seconds(value: str | None) -> float | None:
    """The wait a ``Retry-After`` header asks for, in seconds: a number of seconds or a date."""
    if value is None:
        return None
    if _SECONDS.fullmatch(value.strip()):
        return float(value.strip())
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    return max(0.0, when.timestamp() - time.time())
