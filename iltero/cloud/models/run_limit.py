"""The server's answer when it opens no run because the organization has reached a limit of its Iltero plan."""

from __future__ import annotations

from typing import Literal

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Identifier, Timestamp
from pydantic import Field


class RunLimitReachedResponse(StrictModel):
    """The limit that was reached, and when it resets. The server sends it only instead of opening a new run."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    kind: Literal["RunLimitReached"]
    # A limit this CLI may not know, so it is read as text.
    limit: Identifier
    # Null for a limit that does not reset, such as the one on stored data.
    resets_at: Timestamp | None
