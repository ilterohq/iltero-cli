"""The marker a context or a record holds for a fact that a tool did not report."""

from __future__ import annotations

from typing import Any, Final

from iltero_schemas.models.common.unknown_markers import NotReported

# What a context or a record holds for a fact the tool did not report. A null would read as a known value.
NOT_REPORTED: Final = NotReported.model_validate({"__unknown": True, "reason": "not_reported_by_tool"})


def reported(value: Any) -> Any:
    """A fact as the tool reported it, or the marker that says it did not."""
    return NOT_REPORTED.model_dump(mode="json") if value is None else value
