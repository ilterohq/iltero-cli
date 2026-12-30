"""Cutting a stage's evaluation results into batches the server reads."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any, Final

from iltero_schemas.canonical.common.encoding import canonical_bytes

from iltero.cloud.models.ingest import MAX_BATCH_EVENTS, MAX_UPLOAD_BYTES

# Room left in a batch for its own fields around the results, under the server's body limit.
_BATCH_HEADER_ROOM: Final = 4 * 1024


def batches(events: list[dict[str, Any]]) -> Iterator[list[dict[str, Any]]]:
    """``events`` in batches the server reads: at most 2,000 results, and under its body limit."""
    batch: list[dict[str, Any]] = []
    size = _BATCH_HEADER_ROOM
    for event in events:
        length = len(canonical_bytes(event)) + 1
        if batch and (len(batch) == MAX_BATCH_EVENTS or size + length > MAX_UPLOAD_BYTES):
            yield batch
            batch, size = [], _BATCH_HEADER_ROOM
        batch.append(event)
        size += length
    if batch:
        yield batch
