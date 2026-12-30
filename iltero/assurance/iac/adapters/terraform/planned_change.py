"""What the applied plan says about one change, read the same way by the log's reading and the state's."""

from __future__ import annotations

from typing import Any


def moved_from(resource: dict[str, Any]) -> str | None:
    """The address a ``moved`` block renamed the resource from, as the plan says."""
    previous: str | None = resource["tool_data"]["previous_address"]
    return previous


def imported(resource: dict[str, Any]) -> bool:
    """Whether the plan brings an existing cloud resource under Terraform's management."""
    return resource["tool_data"]["importing"] is not None
