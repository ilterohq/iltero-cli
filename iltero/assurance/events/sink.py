"""Write a run's events to its record: one file, every event checked, in a fixed order.

The file is the list of events as the runner produced them — assertion
order, then subject order — in the form the contract gives a stage's events
file, written atomically with private permissions. Its digest is what the
record cites for it.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from iltero_schemas.canonical import digest
from iltero_schemas.models.common.events_file import events_file_bytes

from iltero.assurance.events.check import checked_event
from iltero.core.fs import atomic_write_private, ensure_output_dir

EVENTS_FILE = "events.json"


@dataclass(frozen=True)
class EventsFile:
    """Where the events were written, how many, and the digest of the bytes."""

    path: Path
    count: int
    digest: str


def write_events(out_dir: Path, events: Sequence[dict[str, Any]]) -> EventsFile:
    """Write ``events`` under ``out_dir``; each is checked against the contract first."""
    data = events_file_bytes([checked_event(event) for event in events])
    path = ensure_output_dir(out_dir) / EVENTS_FILE
    atomic_write_private(path, data, durable=True)
    return EventsFile(path, len(events), digest(data))
