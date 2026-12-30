"""A stage the run leaves out of scope, confirmed by the server that opened the run.

The policy the server holds for an environment can leave a stage out of a run.
The record the run's first stage wrote then says so. When the left-out stage's
job asks for a run token, the server answers that the run does not expect the
stage, and issues no token. The CLI holds that answer to the job and to the
unit's record. Only when every part agrees does the stage end without checking
anything. Any disagreement stops the job.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.car.completeness import left_out_because, left_out_entry
from iltero.assurance.run.explain import stage_word
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.prior import LeftOutStage
from iltero.assurance.run.stage_scope import ENVIRONMENT_POLICY
from iltero.cloud.identity.job_identity import JobIdentity
from iltero.cloud.models.ci_job import JobKey
from iltero.cloud.models.runs import RunTokenRequest, RunTokenResponse, StageNotExpectedResponse
from iltero.cloud.runs.identity_call import with_job_identity
from iltero.cloud.runs.job import check_job
from iltero.cloud.runs.token import ask_for_run_token
from iltero.cloud.transport import Transport
from iltero.core.exceptions import IntegrityError


@dataclass(frozen=True)
class StageOutOfScope:
    """A stage the unit's record and the server agree the run leaves out of scope. It holds no token."""

    stage: Stage
    unit: str
    # The run's identity, as the record names it.
    run: dict[str, str]
    record_file: str
    # The digest of the record file as it was read.
    record_digest: str
    # Why the record leaves the stage out, in words.
    reason: str
    expected_stages: tuple[str, ...]
    left_out_by: str
    # When the server answered, by its own clock.
    server_time: str
    # The CI job the server verified.
    ci_job: JobKey
    # What the job's reader is told when the job itself was not compared. ``None`` when nothing.
    warning: str | None

    def fields(self) -> dict[str, Any]:
        """What a script reads: the stage, the unit, the run, that the stage is out of scope, and what bound it."""
        return {
            "stage": self.stage.value,
            "unit": self.unit,
            "run": dict(self.run),
            "in_scope": False,
            "record": self.record_file,
            "record_digest": self.record_digest,
            "expected_stages": list(self.expected_stages),
            "left_out_by": self.left_out_by,
            "server_time": self.server_time,
            "ci_job": self.ci_job._asdict(),
        }

    def sentence(self) -> str:
        """What happened, for a person."""
        return (
            f"The server says run {self.run['id']} does not expect the {stage_word(self.stage.value)} stage, and the "
            f"record for unit {self.unit} agrees: {self.reason}. Nothing was checked, added to the record, stored or "
            "uploaded."
        )


def refuse_token_for_left_out_stage(left_out: LeftOutStage, answer: RunTokenResponse) -> IntegrityError:
    """The refusal of a run token for a stage the unit's record leaves out (exit 9)."""
    return IntegrityError(
        f"The record under --out leaves out the {stage_word(left_out.stage.value)} stage, because "
        f"{left_out_because(left_out.prior.car, left_out.stage)}, but the server issued a run token for that stage in "
        f"run {answer.run_id}."
    )


def bind_out_of_scope(
    environ: Mapping[str, str],
    answer: StageNotExpectedResponse,
    identity: JobIdentity,
    left_out: LeftOutStage,
    layout: OutLayout,
) -> StageOutOfScope:
    """Hold the server's answer that its run does not expect a stage to this job and to the unit's record.

    The job is compared first, as for a token answer (exit 8 when it is another job). Then the answer must name the
    record's run, the stage asked for, and the record's expected stages in the same order, and the record must leave
    the stage out because of the environment's policy. Any difference raises ``IntegrityError`` (exit 9). The answer
    names none of the run's stack, application or environment. Its run id binds it to them, because the
    server found the run from this job's request, and the record's environment was already held to ``--environment``.
    """
    warning = check_job(environ, answer.ci_identity, identity)
    car = left_out.prior.car
    stage = left_out.stage
    said = f"The server says run {answer.run_id} does not expect the {stage_word(answer.stage)} stage"
    if answer.run_id != car.run.id:
        raise IntegrityError(
            f"{said}, but the record under --out belongs to run {car.run.id}. Give a new folder with --out."
        )
    if answer.stage != stage.value:
        raise IntegrityError(f"{said}, but this job asked for the {stage_word(stage.value)} stage.")
    recorded = [expected.value for expected in car.expected_stages]
    if answer.expected_stages != recorded:
        raise IntegrityError(
            f"{said}, and that it expects the stages {', '.join(answer.expected_stages)}, but the record under --out "
            f"names {', '.join(recorded)}."
        )
    entry = left_out_entry(car, stage)
    if entry is None or entry.reason != ENVIRONMENT_POLICY:
        raise IntegrityError(
            f"{said} because of the environment's policy, but the record under --out leaves it out because "
            f"{left_out_because(car, stage)}."
        )
    return StageOutOfScope(
        stage=stage,
        unit=layout.unit,
        run={"id": car.run.id, "opened_by": car.run.opened_by},
        record_file=str(layout.car_file),
        record_digest=left_out.prior.digest,
        reason=left_out_because(car, stage),
        expected_stages=tuple(answer.expected_stages),
        left_out_by=answer.left_out_by,
        server_time=answer.server_time,
        ci_job=answer.ci_identity.job_key(),
        warning=warning,
    )


def left_out_stage_answer(
    transport: Transport,
    environ: Mapping[str, str],
    url: str,
    request: RunTokenRequest,
    left_out: LeftOutStage,
    layout: OutLayout,
) -> StageOutOfScope:
    """Ask the server, over ``transport``, about a stage the unit's record leaves out, and hold its answer to the record
    and this job.

    A run token for that stage is refused (exit 9). No reply is asked for and no bundle is fetched: the stage checks
    nothing.
    """
    answer, identity = with_job_identity(
        environ, url, lambda job: ask_for_run_token(transport, job.token, request), sleep=time.sleep
    )
    if isinstance(answer, RunTokenResponse):
        raise refuse_token_for_left_out_stage(left_out, answer)
    return bind_out_of_scope(environ, answer, identity, left_out, layout)
