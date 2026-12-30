"""What post-verify is given, the checks that can stop it, and the drift check it builds from two readings.

After the deployment, the pipeline asks the IaC tool to read every resource its state holds back from the cloud,
twice, without changing anything. Post-verify is given both readings. A resource has drifted when the second, later
reading finds it differing from what the apply left. A resource that differed in the first reading only is listed
apart, and is not counted as drifted. The record does not say why it differed.

Every check here runs before any evaluation. When one fails, post-verify stops and the record stays as it was:

- The record has no post-deploy stage, so there is no deployment to read back.
- The readings are not two, are the same file, or are less than the minimum interval apart.
- The first reading was taken before the apply ended or before the post-deploy stage ran.
- A reading was written by another IaC tool than the one that applied the deployment.
- A reading does not hold exactly the resources the deployment left, so the state changed since.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.event import Executor
from iltero_schemas.models.common.fields import parse_timestamp
from iltero_schemas.models.iac.drift_check import (
    MAX_MINIMUM_INTERVAL_SECONDS,
    DriftCheck,
    DriftedResource,
    read_no_earlier_than,
)
from iltero_schemas.redaction.common.policy import RedactionPolicy
from pydantic import ValidationError

from iltero.assurance.car.change import iac_change
from iltero.assurance.evaluation.evaluator import Sandbox
from iltero.assurance.iac.options import IacOptions
from iltero.assurance.iac.readings import RefreshReading
from iltero.assurance.iac.tool import IacTool
from iltero.assurance.run.attribution import executor_of
from iltero.assurance.run.digest_rule import DigestRule
from iltero.assurance.run.explain import plural
from iltero.assurance.run.origin import RunOrigin
from iltero.assurance.run.record import units_file_record
from iltero.assurance.run.request import AssureRequest, refuse_unused
from iltero.assurance.run.stage_scope import StageScope, stage_scope_of
from iltero.config.units import project_units
from iltero.core.exceptions import EvaluatorError, InvalidInputError, UsageError, contract_problems

STAGE = Stage.POST_VERIFY
# The activity this stage belongs to: an infrastructure-as-code change.
ACTIVITY = IAC_CHANGE
# The least time between the two readings when none is given: long enough for most values to settle after an apply.
DEFAULT_MINIMUM_INTERVAL_SECONDS: Final = 60
# The number of readings post-verify compares.
READINGS: Final = 2
_NANOSECONDS_PER_SECOND: Final = 1_000_000_000


@dataclass(frozen=True)
class PostVerifyInputs:
    """Everything the post-verify stage needs. The command fills it in; the stage never reads options itself."""

    # The two refresh-only plans, in the order the pipeline took them.
    refresh_plans: tuple[Path, Path]
    # The state after the apply that post-deploy read, for the checks the plan stage postponed. ``None`` when not given.
    state: Path | None
    minimum_interval_seconds: int
    # Whether a failed check fails the step. The record shows the failure either way.
    fail_on_difference: bool
    # The IaC tool that wrote the readings. It must be the tool that applied the deployment.
    iac_tool: IacTool
    # The environment comes from the record. If this is given, it must match the record's.
    environment: str | None
    assertion_paths: list[Path]
    custom_policy_paths: list[Path]
    policy: RedactionPolicy
    executor: Executor
    unit: str
    out_dir: Path
    scratch: Path
    scratch_dir: Path
    opa_path: Path | None
    sandbox: Sandbox
    # Which stages the project declares now; it must be the scope the run was started with.
    stages: StageScope
    # The units file the project declares, as the run records it; ``None`` without one.
    units_file: dict[str, Any] | None
    # Who opened the run.
    origin: RunOrigin


def post_verify_inputs(request: AssureRequest, iac: IacOptions) -> PostVerifyInputs:
    """Build the stage's inputs from the options. Refuse an option that has no meaning at this stage."""
    unused = {
        "--plan": iac.plan,
        "--saved-plan": iac.saved_plan,
        "--apply-log": iac.apply_log,
        "--state-unreadable": iac.state_unreadable,
        "--scanner/--scanner-report": request.scans,
        "--scanner-check-mapping": iac.scanner_check_mapping,
        "--require-scanner": iac.scanners_required_by_option,
        "--local-exceptions": iac.local_exceptions,
        # The gate after a deployment cannot hold the deployment back, so it is never advisory.
        "--advisory": request.advisory,
    }
    refuse_unused(STAGE, unused)
    if len(iac.refresh_plans) != READINGS:
        raise UsageError(
            "The post-verify stage requires two readings, taken one after the other. Give "
            "--refresh-plan FIRST --refresh-plan SECOND."
        )
    interval = iac.minimum_interval_seconds
    interval = DEFAULT_MINIMUM_INTERVAL_SECONDS if interval is None else interval
    if not 1 <= interval <= MAX_MINIMUM_INTERVAL_SECONDS:
        raise UsageError(f"--minimum-interval-seconds: Give a number from 1 to {MAX_MINIMUM_INTERVAL_SECONDS}.")
    config = request.config
    # The drift check is a starter assertion, so a project does not need post-verify assertions of its own.
    paths = request.origin.rules.paths(request.rule_options, required=False)
    first, second = iac.refresh_plans
    return PostVerifyInputs(
        refresh_plans=(first, second),
        state=iac.state,
        minimum_interval_seconds=interval,
        fail_on_difference=iac.fail_on_difference is not False,
        iac_tool=iac.tool,
        environment=request.environment,
        assertion_paths=paths.assertions,
        custom_policy_paths=paths.custom_policies,
        policy=request.policy,
        executor=executor_of(),
        unit=request.unit,
        out_dir=request.out_dir,
        scratch=request.scratch,
        scratch_dir=request.scratch_dir,
        opa_path=request.opa_path,
        sandbox=request.sandbox,
        stages=request.origin.terms.stage_scope(stage_scope_of(config, iac.tool.name)),
        units_file=units_file_record(project_units(config)),
        origin=request.origin,
    )


@dataclass(frozen=True)
class Readings:
    """The two readings, in the order the pipeline took them."""

    first: RefreshReading
    second: RefreshReading


def read_readings(inputs: PostVerifyInputs) -> Readings:
    """Read both refresh-only plans. A file the tool did not write correctly is an input error."""
    first, second = (inputs.iac_tool.read_refresh_plan(path) for path in inputs.refresh_plans)
    return Readings(first, second)


def _nanoseconds(timestamp: str) -> int:
    """``timestamp`` as nanoseconds since the epoch, so two times compare to the nanosecond."""
    whole, fraction = parse_timestamp(timestamp)
    return int(whole.timestamp()) * _NANOSECONDS_PER_SECOND + fraction


def check_readings(readings: Readings, car: CAR, minimum_interval_seconds: int, observed_at: str) -> None:
    """Refuse readings that cannot be a reading back of this record's deployment, taken after it."""
    change = iac_change(car)
    deployment, identity, post_deploy = (
        change.deployment,
        change.identity,
        car.stages.get(Stage.POST_DEPLOY),
    )
    if deployment is not None and not deployment.apply.state_read:
        raise InvalidInputError(
            "The post-deploy stage did not read the state after the apply, so the record names no resource "
            "identities. Post-verify has nothing to read back."
        )
    if deployment is None or identity is None or post_deploy is None:
        raise InvalidInputError("The record has no post-deploy stage. Post-verify reads back what a deployment left.")
    first, second = readings.first, readings.second
    applied_by = deployment.apply.source.tool
    if {first.tool, second.tool} != {applied_by}:
        raise InvalidInputError(f"The readings were not taken by {applied_by}, which applied the deployment.")
    if first.tool_version != second.tool_version:
        raise InvalidInputError("The two readings were taken by different versions of the IaC tool.")
    if first.source_digest == second.source_digest:
        raise InvalidInputError("The two readings are the same file. Take the reading twice.")
    apart = _nanoseconds(second.taken_at) - _nanoseconds(first.taken_at)
    if apart < minimum_interval_seconds * _NANOSECONDS_PER_SECOND:
        raise InvalidInputError(
            "The second reading was taken "
            f"{plural(max(apart, 0) // _NANOSECONDS_PER_SECOND, 'second', 'seconds')} after the first. "
            f"Take it at least {minimum_interval_seconds} seconds after."
        )
    after = [post_deploy.observed_at] + ([] if deployment.apply.timing is None else [deployment.apply.timing.ended_at])
    # A tool may date a reading in whole seconds. A reading dated in the second the apply ended is not earlier than it.
    if not all(read_no_earlier_than(first.taken_at, moment) for moment in after):
        raise InvalidInputError("The first reading was taken before the apply ended or before the post-deploy stage.")
    if _nanoseconds(second.taken_at) > _nanoseconds(observed_at):
        raise InvalidInputError("The second reading is dated later than this machine's clock.")
    left = {entry.iac.address for entry in identity.resolved} | {item.address for item in identity.unresolved}
    for reading in (first, second):
        # A resource the cloud no longer holds is gone from the reading's state, and listed among its differences.
        held = {found.address for found in reading.state.resources} | {address for address, _ in reading.differences}
        if held != left:
            raise InvalidInputError(
                "A reading does not hold exactly the resources the deployment left, so the state changed since. "
                "Read the resources back right after this deployment."
            )


def drift_check_of(readings: Readings, car: CAR, minimum_interval_seconds: int, digests: DigestRule) -> DriftCheck:
    """The drift check: what the later reading found differing, what differed in the first reading only, and what
    differed only by empty tags in the latest reading that found it different.

    ``digests`` names each reading's file in the form the run names given files by. That the two readings are two
    files was checked on their plain digests, before.
    """
    change = iac_change(car)
    identity = change.identity
    if identity is None:
        raise InvalidInputError("The record has no identities. Post-verify reads back what a deployment left.")
    first, second = dict(readings.first.differences), dict(readings.second.differences)
    latest = sorted(second)
    first_only = sorted(first.keys() - second.keys())
    empty_tags_only = sorted(
        set(readings.second.empty_tags_only) | (set(readings.first.empty_tags_only) - second.keys())
    )
    try:
        return DriftCheck(
            run_id=car.run.id,
            change_digest=change.digest,
            tool=readings.second.tool,
            tool_version=readings.second.tool_version,
            resources_read=len(identity.resolved) + len(identity.unresolved),
            first_reading_at=readings.first.taken_at,
            second_reading_at=readings.second.taken_at,
            first_reading_digest=digests.given_file(readings.first.source_digest),
            second_reading_digest=digests.given_file(readings.second.source_digest),
            minimum_interval_seconds=minimum_interval_seconds,
            differences=[DriftedResource(address=address, difference=second[address]) for address in latest],
            differences_count=len(latest),
            first_reading_only_differences=[
                DriftedResource(address=address, difference=first[address]) for address in first_only
            ],
            empty_tags_only_differences=empty_tags_only,
        )
    except ValidationError as exc:
        raise EvaluatorError(
            f"The drift check would not meet the contract: {contract_problems(exc).rstrip('.')}."
        ) from None
