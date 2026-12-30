"""The time by which a stage's scanners must have ended.

A run the server opened gives the job access to the server for a limited time, and the stage still has to send its
record after the scans. So the caller sets a deadline, and every scanner run ends by then.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, replace

from iltero.assurance.scanners.pinned.pinned_run import RunLimits
from iltero.core.exceptions import EvaluatorError


@dataclass(frozen=True)
class ScanDeadline:
    """When the scans must have ended, on the clock of ``time.monotonic``, which no change of the date moves."""

    ends_at: float

    @classmethod
    def after(cls, seconds: float) -> ScanDeadline:
        """The deadline ``seconds`` from now."""
        return cls(time.monotonic() + seconds)

    def require_time_left(self) -> float:
        """The seconds left. None left stops the stage (exit 4)."""
        left = self.ends_at - time.monotonic()
        if left <= 0:
            raise EvaluatorError(
                "The scans did not end in time for the stage to send its record to the server. Run the pipeline again, "
                "on a faster runner if this happens often."
            )
        return left

    def within(self, limits: RunLimits) -> RunLimits:
        """``limits``, with its time cut to what is left."""
        return replace(limits, timeout_seconds=min(limits.timeout_seconds, self.require_time_left()))
