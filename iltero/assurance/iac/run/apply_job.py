"""What the pre-deploy stage of an infrastructure change checks about the job that applies it.

In a run the server opened, the job that applies the change may be a later job than the one that planned it. That
job gives the pre-deploy stage the saved plan file it will apply, and the plan the IaC tool renders from that file.
The CLI reads both, and checks the saved plan file, before it asks the server for anything. The saved plan file is
hashed once, and the server is sent its digest. The rendered plan must be the plan the plan stage checked, by the
same IaC tool and digest rule. Its digest is keyed with the run's key, which comes with the run token, so the CLI
compares it as soon as the token arrives, before it asks for anything else. The CLI then reports that digest to the
server with its request for the reply.

Once the details the server gave of the job that applies the change arrive, the CLI holds them to this run before
anything is evaluated. The contract's own rules decide whether the details name this run's plan-stage record,
saved plan file and approvals, and whether a production environment requires an approval. The CLI also checks that
the details are about this job, that the plan stage was timed no later than the server accepted its record, and that
the server's echo of the saved plan file and of the rendered plan is what the CLI sent. Details the server could not
supply are the unknown marker. They need none of these checks, and the stage then cannot pass.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.fields import Digest, nanoseconds_between
from iltero_schemas.models.common.reference_time import ReferenceTime
from iltero_schemas.models.common.server_held_parts import Approvals
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer
from iltero_schemas.models.iac.apply_job_details import (
    ONE_JOB_FLOW,
    AcceptedPlanStageRecord,
    ApplyJobDetails,
    PlanFileNotSent,
    RenderedPlan,
    check_apply_job_details,
    check_approval_requirement,
)

from iltero.assurance.car.change import iac_change
from iltero.assurance.iac.context.plan import SavedPlanFile, plan_digest, saved_plan_file
from iltero.assurance.iac.readings import PlanDigest, PlanReading
from iltero.assurance.iac.run.replan import check_replan_given, read_replan
from iltero.assurance.iac.tool import IacTool
from iltero.assurance.run.digest_rule import DigestRule
from iltero.assurance.run.stage import runner_time
from iltero.core.exceptions import EvaluatorError, IntegrityError, InvalidInputError, UsageError

# Why a later apply job cannot be checked when the plan stage was given no saved plan file, and what to do.
SAVED_PLAN_REQUIRED = (
    "This run applies its plan in a later job, but the plan stage was given no saved plan file. Run the plan stage "
    "again with --saved-plan."
)


@dataclass(frozen=True)
class ApplyJobPaths:
    """The files the job that applies the change gives the pre-deploy stage, as the options name them."""

    # The IaC tool whose plan ``plan`` is.
    tool: IacTool
    # The plan the IaC tool renders from the saved plan file, or ``None`` when none was given.
    plan: Path | None
    # The saved plan file the job will apply, or ``None`` when none was given.
    saved_plan: Path | None
    # The plan the job made again before it applies, or ``None`` when none was given.
    replan: Path | None


@dataclass(frozen=True)
class ApplyJobFiles:
    """The files the job that applies the change gave, once read: the saved plan file by its digest, when one was given,
    and the rendered plan."""

    saved_plan: SavedPlanFile | None
    rendered_plan: PlanReading
    # The plan the job made again before it applies, or ``None`` when none was given.
    replan: PlanReading | None

    @property
    def saved_plan_digest(self) -> str | None:
        """The digest of the saved plan file the CLI sends the server, or ``None`` when none was given."""
        return None if self.saved_plan is None else self.saved_plan.digest


def read_apply_job_files(paths: ApplyJobPaths, car: CAR) -> ApplyJobFiles:
    """Hash the saved plan file and compare it with what ``car``'s plan stage checked, and read the rendered plan and
    the re-plan.

    Raise ``UsageError`` when no rendered plan was given, before any file is read. Raise ``IntegrityError`` when the
    saved plan file is not the one the plan stage checked. This catches a mistake in the job.
    The rendered plan is compared later, with ``keyed_rendered_plan``, once the run's key is known.
    """
    rendered_path = _required_rendered_plan(paths)
    plan = iac_change(car).plan
    saved = saved_plan_file(paths.saved_plan)
    if saved is not None and plan.artifact_digest is not None and saved.digest != plan.artifact_digest:
        raise IntegrityError(
            f"--saved-plan: This file ({saved.digest}) is not the saved plan file the plan stage checked "
            f"({plan.artifact_digest}). Give the pre-deploy stage the saved plan file the plan stage was given."
        )
    return ApplyJobFiles(saved, paths.tool.read_plan(rendered_path), read_replan(paths.tool, paths.replan))


def _required_rendered_plan(paths: ApplyJobPaths) -> Path:
    """The rendered plan's file. Raise ``UsageError``, with the IaC tool's own command, when none was given."""
    if paths.plan is None:
        raise UsageError(
            "The pre-deploy stage requires --plan. Give the plan the IaC tool renders from the saved plan file the "
            f"job will apply. For example, run `{paths.tool.plan_json_command}`."
        )
    return paths.plan


def keyed_rendered_plan(files: ApplyJobFiles, car: CAR, digests: DigestRule) -> RenderedPlan:
    """The rendered plan, keyed under the run's rule ``digests``, as the CLI reports it to the server.

    Raise ``IntegrityError`` unless it is the plan ``car``'s plan stage checked, read by the same IaC tool.
    """
    rendered = plan_digest(files.rendered_plan, digests, _no_kept_copy)
    _check_rendered_plan(rendered, PlanDigest.of(iac_change(car).plan))
    return RenderedPlan(digest=rendered.value, digest_version=rendered.version, tool=rendered.tool)


def _check_rendered_plan(rendered: PlanDigest, evaluated: PlanDigest) -> None:
    """Raise ``IntegrityError`` unless the rendered plan is the checked plan, read by the same IaC tool and rule."""
    if rendered == evaluated:
        return
    if (rendered.tool, rendered.version) == (evaluated.tool, evaluated.version):
        raise IntegrityError(
            "--plan: This plan's content differs from the plan the plan stage checked. Render it from the saved plan "
            "file the plan stage was given."
        )
    raise IntegrityError(
        f"--plan: This plan was read as {rendered.tool} with digest rule {rendered.version}, but the plan stage read "
        f"its plan as {evaluated.tool} with digest rule {evaluated.version}. Use the same IaC tool and digest rule as "
        "the plan stage."
    )


def _no_kept_copy() -> Any:
    """A pre-deploy stage keeps no copy of the rendered plan. Only a run the server opened has a pre-deploy stage, and
    its rule never asks for the kept copy."""
    raise EvaluatorError("the rendered plan is compared only in a run the server opened, by its keyed digest")


@dataclass(frozen=True)
class VerifiedJob:
    """The CI job the server verified for the run token: its run, the run's attempt and the job, when known."""

    run_id: str
    attempt: int | None
    job_id: str | None


@dataclass(frozen=True)
class ServedApplyJob:
    """What the details of the apply job are held to, besides the details themselves."""

    run_id: str
    # The change digest the details were issued for.
    change_digest: str
    approvals: Approvals | NotSuppliedByTheServer
    production: bool | None
    job: VerifiedJob
    # The rendered plan this job reported with its request for the details.
    rendered_plan_sent: RenderedPlan


def check_served_apply_job(
    details: ApplyJobDetails | NotSuppliedByTheServer, files: ApplyJobFiles, car: CAR, served: ServedApplyJob
) -> None:
    """Raise unless the details the server gave of the job that applies the change hold for this run.

    The check runs before anything is evaluated.

    A later apply job whose plan stage was given no saved plan file is refused as input that cannot support the flow.
    A later apply job that gave no re-plan is refused as a usage error. Any other mismatch is an integrity
    failure.
    """
    if isinstance(details, NotSuppliedByTheServer):
        return
    plan = iac_change(car).plan
    later = details.flow != ONE_JOB_FLOW
    # The contract refuses this too. Checked first, it says what to fix rather than that the details are wrong.
    if later and plan.artifact_digest_source != "saved_plan":
        raise InvalidInputError(SAVED_PLAN_REQUIRED)
    check_replan_given(details, files.replan)
    accepted = AcceptedPlanStageRecord(
        run_id=served.run_id,
        change_digest=served.change_digest,
        plan_digest=plan.digest,
        artifact_digest=plan.artifact_digest,
    )
    try:
        check_apply_job_details(details, served.approvals, accepted, plan.artifact_digest_source)
        check_approval_requirement(details, served.production)
    except ValueError as exc:
        raise IntegrityError(
            f"The server's details about the apply job do not match this run: {str(exc).rstrip('.')}."
        ) from None
    plan_stage = car.stages.get(Stage.PLAN)
    if plan_stage is None:
        raise IntegrityError(
            "The unit's record has no plan stage, so the CLI cannot compare the server's details about the apply job "
            "with it."
        )
    if nanoseconds_between(plan_stage.reference_time.value, details.plan_stage_record_accepted_at) < 0:
        raise IntegrityError(
            "The plan stage has a later time than the time at which the server says it accepted the plan "
            "stage's record."
        )
    _check_job(details, served.job)
    _check_received_plan_file(details, files)
    _check_rendered_plan_echo(details, served.rendered_plan_sent)


def _check_job(details: ApplyJobDetails, job: VerifiedJob) -> None:
    """Raise unless the details are about the CI job the server verified for this run token."""
    named = details.apply_job
    same_job = job.job_id is None or job.job_id == named.ci_job_id
    if (job.run_id, job.attempt) != (named.ci_run_id, named.ci_run_attempt) or not same_job:
        raise IntegrityError(
            f"The server's details are about the apply job of CI run {named.ci_run_id}, attempt "
            f"{named.ci_run_attempt}, not about this job."
        )


def _check_received_plan_file(details: ApplyJobDetails, files: ApplyJobFiles) -> None:
    """Raise unless the server's echo of the saved plan file is what the CLI sent.

    A run that plans and applies in one job has no saved plan file to compare, so the server serves none, whatever was
    sent. A later apply job gets back the digest it sent, or the marker that it sent none.
    """
    received = details.received_plan_file_digest
    if details.flow == ONE_JOB_FLOW:
        expected: Digest | PlanFileNotSent | None = None
    elif files.saved_plan_digest is None:
        expected = PlanFileNotSent(outcome="not_sent")
    else:
        expected = files.saved_plan_digest
    if received != expected:
        raise IntegrityError("The server's details about the apply job do not name the saved plan file this job sent.")


def _check_rendered_plan_echo(details: ApplyJobDetails, sent: RenderedPlan) -> None:
    """Raise unless the server's echo of the rendered plan is what the CLI reported.

    A run that plans and applies in one job serves none, whatever was sent, and the contract refuses details that name
    one. A later apply job gets back the rendered plan it reported.
    """
    if details.flow == ONE_JOB_FLOW:
        return
    if details.rendered_plan != sent:
        raise IntegrityError(
            "The server's details about the apply job do not name the rendered plan this job reported."
        )


def pre_deploy_reference_time(details: ApplyJobDetails | NotSuppliedByTheServer, observed_at: str) -> ReferenceTime:
    """The pre-deploy stage's reference time: the server's, when it issued the details of the job that applies the
    change, otherwise the runner's clock when the stage started."""
    if isinstance(details, ApplyJobDetails):
        return ReferenceTime(value=details.reply_issued_at, source="server")
    return runner_time(observed_at)
