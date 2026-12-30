"""A CI job in names every CI system shares.

Each CI system names its run, its attempt and its job by its own field names.
Not every CI system has attempts: some give a re-run job a new run or job id.
``JobKey`` gives them one shape, so the CLI compares the job it runs in with
the job the server verified without knowing which CI system issued the token.
"""

from __future__ import annotations

from typing import NamedTuple


class JobKey(NamedTuple):
    """A CI job: its CI system, its run, the run's attempt when the system has one, and the job when the token names it.

    Keys compare only for equality. A ``job_id`` of ``None`` names no job, so it is never taken as a match: compare
    ``provider``, ``run_id`` and ``attempt``, and ``job_id`` only when both sides name one.
    """

    provider: str
    run_id: str
    # Compared on its own, a later attempt is greater. ``None`` for a CI system that has no attempts.
    attempt: int | None
    job_id: str | None
