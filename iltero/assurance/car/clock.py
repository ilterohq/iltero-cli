"""How a report names the clock a stage took its reference time from."""

from __future__ import annotations

from iltero_schemas.models.common.reference_time import ReferenceTime

# The clock a stage took its reference time from.
CLOCKS = {
    "runner_clock": "the runner's clock, not a trusted time source",
    "server": "the time the server gave",
}


def clock_words(time: ReferenceTime) -> str:
    """The clock ``time`` was read from, such as "the runner's clock, not a trusted time source"."""
    return CLOCKS[time.source]
