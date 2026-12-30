"""What `record verify` says about the CI job each stage of a run ran in.

When a server opens a run, it verifies the CI job of each stage from the
identity token the CI system issued to the job. The record does not carry
that job: only the server can confirm it. The CI job line says where to
look.
"""

from __future__ import annotations

from iltero_schemas.models.common.car import CAR

NO_CI_JOB = "NONE — this is a local run, and no server verified a CI job"
HELD_BY_SERVER = "NOT IN THE RECORD — the server that opened run {run} holds the CI job of each stage. Ask that server"


def ci_job(car: CAR) -> str:
    """Whether a server verified the CI job of each stage, and where that is kept."""
    if car.run.opened_by == "server":
        return HELD_BY_SERVER.format(run=car.run.id)
    return NO_CI_JOB
