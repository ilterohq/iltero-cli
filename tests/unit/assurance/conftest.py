"""Fixtures shared by the tests that fake the evaluator process."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

from iltero.core.subprocess import Completed


def completed(**overrides: Any) -> Completed:
    """A finished process; every field explicit so a new field on ``Completed`` fails here."""
    fields: dict[str, Any] = {
        "returncode": 0,
        "signal": None,
        "stdout": b"",
        "stderr": b"",
        "timed_out": False,
        "overflowed": False,
        "stderr_truncated": False,
        "memory_limit_bytes": None,
        "wall_time_seconds": 0.1,
    }
    fields.update(overrides)
    return Completed(**fields)


def fake_runner(seen: dict[str, Any], side_effect: Callable[[Path], None] | None = None) -> Callable[..., Completed]:
    """A stand-in for ``core.subprocess.run`` that records its call and answers with ``seen['reply']``."""

    def fake_run(argv: Sequence[str], *, env: Mapping[str, str], cwd: Path, **kwargs: Any) -> Completed:
        seen.update(argv=list(argv), env=dict(env), cwd=cwd, **kwargs)
        if side_effect is not None:
            side_effect(cwd)
        reply: Completed = seen["reply"]
        return reply

    return fake_run


@pytest.fixture
def state(tmp_path: Path) -> Path:
    """A private directory standing in for the scratch directory."""
    directory = tmp_path / "state"
    directory.mkdir(0o700)
    return directory
