"""Wording every part of a report shares: how a value is shown, and how a list cut at its cap says so."""

from __future__ import annotations

from typing import Any

from iltero.assurance.car.report.model import Block, Paragraph
from iltero.assurance.run.explain import plural
from iltero.core.console import flatten_text

# The most planned or applied changes the report lists. The rest are counted, and the record has them all.
MAX_CHANGES = 50
NOT_RECORDED = "Not recorded"


def plain(value: Any) -> str:
    """A value as the report shows it: on one line, with no control character, and otherwise as it was written."""
    return flatten_text(str(value))


def more(total: int) -> list[Block]:
    """The line under a list cut at its cap, counting what it left out."""
    if total <= MAX_CHANGES:
        return []
    left = total - MAX_CHANGES
    return [Paragraph(f"{plural(left, 'more change is', 'more changes are')} in the record.")]
