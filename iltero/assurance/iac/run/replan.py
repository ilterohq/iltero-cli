"""The re-plan check of the pre-deploy stage of an infrastructure change.

In a run the server opened that applies in a later job, the apply job plans the change again before it applies the
saved plan file. That new plan is the re-plan. The pipeline gives it to the pre-deploy stage, beside the plan the IaC
tool rendered from the saved plan file. The CLI compares the two by the resources each would act on and how, with the
contract's comparison. It keeps only the result, with each address as the record's redaction policy leaves it. It never
keeps, uploads or stores the re-plan itself.

The CLI checks what the contract's reader checks again later. The re-plan must be newer than the plan the plan stage
checked, by the time the tool wrote into each, and the checked plan's time is read from the copy the plan stage
kept, because a plan's digest leaves its time out. The re-plan must also be no later than this stage, by the runner's
clock, and no later than the apply's start, which the post-deploy stage checks.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from iltero_schemas.canonical import digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.fields import parse_timestamp
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer
from iltero_schemas.models.iac.apply_job_details import ONE_JOB_FLOW, ApplyJobDetails
from iltero_schemas.models.iac.replan_check import ReplanCheck, read_no_later_than
from iltero_schemas.models.iac.replan_recount import content_name
from iltero_schemas.models.iac.tool_names import PLAN_COLLECTORS
from iltero_schemas.models.iac.tools.variants import KEPT_PLANNED_RESOURCE_READERS, PLANNED_RESOURCE_READERS
from iltero_schemas.redaction.common.policy import RedactionPolicy
from pydantic import ValidationError

from iltero.assurance.car.change import iac_change
from iltero.assurance.car.record_package import read_member
from iltero.assurance.iac.readings import PlanReading
from iltero.assurance.iac.run.replan_differences import replan_differences
from iltero.assurance.iac.tool import IacTool
from iltero.assurance.run.explain import stage_word
from iltero.core.exceptions import IntegrityError, InvalidInputError, UsageError
from iltero.core.strict_json import strict_loads

# Why a later apply job's pre-deploy stage needs the re-plan, and how to give it.
REPLAN_REQUIRED = (
    "This run applies its plan in a later job. That job must plan the change again before it applies "
    "the saved plan file, and give the pre-deploy stage that new plan. Add --replan with it, as JSON."
)


def refuse_replan_outside_pre_deploy(stage: Stage, replan: Path | None) -> None:
    """Raise ``UsageError`` when a stage other than pre-deploy is given a re-plan. Nothing is read."""
    if replan is not None and stage is not Stage.PRE_DEPLOY:
        raise UsageError(
            f"--replan: Only the pre-deploy stage takes a re-plan, not the {stage_word(stage.value)} stage."
        )


def read_replan(tool: IacTool, replan: Path | None) -> PlanReading | None:
    """The pre-deploy stage's re-plan, read once, or ``None`` when none was given.

    Raise ``InvalidInputError`` when the tool's reader refuses it, it names no tool version, or it names
    no time or resource changes the comparison can read.
    """
    if replan is None:
        return None
    reading = tool.read_plan(replan)
    if reading.tool_version is None:
        raise InvalidInputError("--replan: This plan names no version of the IaC tool that wrote it.")
    reader = PLANNED_RESOURCE_READERS.get(reading.tool)
    if reader is None:
        raise InvalidInputError(f"--replan: The CLI cannot compare a re-plan read as {reading.tool}.")
    try:
        reader(reading.document)
    except ValueError as exc:
        raise InvalidInputError(f"--replan: {exc}") from None
    return reading


def check_replan_given(details: ApplyJobDetails, replan: PlanReading | None) -> None:
    """Raise ``UsageError`` when a run that does not plan and apply in one job gave no re-plan."""
    if details.flow != ONE_JOB_FLOW and replan is None:
        raise UsageError(REPLAN_REQUIRED)


def compares_a_replan(details: ApplyJobDetails | NotSuppliedByTheServer) -> bool:
    """Whether the stage compares a re-plan it was given. A run that plans and applies in one job has none to compare,
    so a re-plan given there is read and set aside, as the rendered plan is. When the server could not supply the
    details, the stage compares one it was given."""
    return isinstance(details, NotSuppliedByTheServer) or details.flow != ONE_JOB_FLOW


def replan_check(
    car: CAR,
    root: Path,
    rendered: PlanReading,
    replan: PlanReading,
    policy: RedactionPolicy,
    observed_at: str,
) -> dict[str, Any]:
    """The re-plan check of ``car``'s change, as the record and every pre-deploy input hold it.

    ``root`` is the folder the record names its kept files from, where the plan stage kept its plan. ``policy`` must
    already be the record's.
    Raise ``InvalidInputError`` when the re-plan is not newer than the checked plan, is later than this stage
    (``observed_at``), or the comparison cannot be made or recorded. No message repeats a value from either plan except
    the re-plan's time.
    """
    change = iac_change(car)
    evaluated_at = _evaluated_plan_time(car, root)
    try:
        found = replan_differences(change.plan.tool, rendered.document, replan.document, policy)
        check = ReplanCheck(
            run_id=car.run.id,
            change_digest=change.digest,
            tool=change.plan.tool,
            tool_version=str(replan.tool_version),
            replanned_at=found.replan_timestamp,
            evaluated_plan_resources=found.evaluated_plan_resources,
            replan_resources=found.replan_resources,
            differences=list(found.differences),
            differences_count=len(found.differences),
        )
    except ValidationError:
        raise InvalidInputError("--replan: The comparison with the checked plan cannot be recorded.") from None
    except ValueError as exc:
        raise InvalidInputError(f"--replan: {exc}") from None
    if parse_timestamp(check.replanned_at) <= parse_timestamp(evaluated_at):
        raise InvalidInputError(
            "--replan: This plan is not newer than the plan the plan stage checked. Plan the change again in the "
            "apply job and give that plan."
        )
    if not read_no_later_than(check.replanned_at, observed_at):
        raise InvalidInputError(
            f"--replan: This plan was made at {check.replanned_at}, after this stage started at {observed_at}. "
            "Check that the runner's clock is right."
        )
    return check.model_dump(mode="json", by_alias=True)


def replan_before_the_apply(car: CAR, started_at: str | None) -> None:
    """Raise ``InvalidInputError`` when the apply started before the re-plan the pre-deploy stage recorded."""
    recorded = iac_change(car).replan_check
    if started_at is None or not isinstance(recorded, ReplanCheck):
        return
    if not read_no_later_than(recorded.replanned_at, started_at):
        raise InvalidInputError(
            f"--apply-log: The apply started at {started_at}, before the re-plan that the pre-deploy stage recorded "
            f"was made at {recorded.replanned_at}. Give the apply log of the apply that followed the re-plan."
        )


def _evaluated_plan_time(car: CAR, root: Path) -> str:
    """The time the tool wrote into the plan the plan stage checked, read from the copy the plan stage kept. The plan
    stage of a run the server opened names that copy after its digest."""
    tool = iac_change(car).plan.tool
    kept = [
        ref
        for ref in car.evidence_refs
        if ref.collector.tool == PLAN_COLLECTORS[tool] and ref.ref_id == content_name(ref.digest)
    ]
    reader = KEPT_PLANNED_RESOURCE_READERS.get(tool)
    if len(kept) != 1 or reader is None:
        raise IntegrityError(
            "The record keeps no plan that the plan stage checked, so the CLI cannot compare the re-plan's time."
        )
    data = read_member(root, kept[0].path)
    if digest(data) != kept[0].digest:
        raise IntegrityError(f"{kept[0].path}: The plan the plan stage kept is not the file its record names.")
    try:
        timestamp = reader(strict_loads(data)).timestamp
        parse_timestamp(timestamp)
    except (ValueError, RecursionError):
        raise InvalidInputError(
            "The plan the plan stage kept names no time, so the CLI cannot compare the re-plan's time with it."
        ) from None
    return timestamp
