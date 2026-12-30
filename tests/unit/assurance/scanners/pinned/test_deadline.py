"""The time by which a stage's scanners must have ended."""

from __future__ import annotations

import pytest

from iltero.assurance.scanners.pinned.deadline import ScanDeadline
from iltero.assurance.scanners.pinned.pinned_run import RunLimits
from iltero.core.exceptions import EvaluatorError

LIMITS = RunLimits(timeout_seconds=100.0, memory_bytes=1, max_stdout_bytes=2)


def test_a_run_keeps_its_own_limit_when_the_deadline_is_later() -> None:
    assert ScanDeadline.after(1000).within(LIMITS) == LIMITS


def test_a_run_gets_only_the_time_left_before_the_deadline() -> None:
    limits = ScanDeadline.after(50).within(LIMITS)
    assert 0 < limits.timeout_seconds <= 50
    assert (limits.memory_bytes, limits.max_stdout_bytes) == (1, 2)


def test_no_run_starts_after_the_deadline() -> None:
    with pytest.raises(EvaluatorError, match="did not end in time"):
        ScanDeadline.after(0).within(LIMITS)
