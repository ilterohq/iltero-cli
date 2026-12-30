"""The options only an infrastructure-as-code (IaC) change is checked with.

They name the IaC tool's own files: its plan, its apply log, its state, and the
refresh-only plans read after a deployment. A refresh-only plan reads the
deployed resources and changes nothing. Each stage takes the options it needs
and refuses the others.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.iac.run.apply_job import ApplyJobFiles
from iltero.assurance.iac.tool import IacTool
from iltero.assurance.run.explain import stage_word
from iltero.core.exceptions import UsageError


@dataclass(frozen=True)
class IacOptions:
    """The IaC options of ``iac check`` as given. An option that was not given is ``None`` or empty."""

    # The IaC tool whose files ``plan``, ``apply_log`` and ``state`` are. The command chooses it.
    tool: IacTool
    plan: Path | None
    saved_plan: Path | None
    apply_log: Path | None
    state: Path | None
    # The pipeline says the IaC tool could not read the state after the apply, or could not save it. So there is no
    # ``state`` to give.
    state_unreadable: bool
    # The refresh-only plans the post-verify stage compares, in the order they were taken.
    refresh_plans: tuple[Path, ...]
    # The shortest time allowed between those two readings, in seconds. ``None`` when not given.
    minimum_interval_seconds: int | None
    # Whether a failed post-verify check fails the step; ``None`` when not given.
    fail_on_difference: bool | None
    # The project's own binding set, as given. Only the plan stage applies one.
    scanner_check_mapping: Path | None
    # The scanners ``--require-scanner`` names, as given. Only the plan stage reads scanner reports.
    scanners_required_by_option: tuple[str, ...]
    # The project's own exceptions file, as given. Only the plan stage reads one.
    local_exceptions: Path | None
    # The cache folder the setting names, or ``None`` for the default one. Only the plan stage of a run the server
    # opened reads it, and only when the run requires scanners.
    cache_dir: Path | None
    # The files the job that applies the change gave the pre-deploy stage, as the CLI read and checked them before it
    # asked the server for anything. ``None`` at every other stage.
    apply_job: ApplyJobFiles | None


def post_verify_options(options: IacOptions) -> dict[str, object]:
    """The options only the post-verify stage takes, as given. Another stage refuses them."""
    return {
        "--refresh-plan": options.refresh_plans,
        # Zero is also a value given.
        "--minimum-interval-seconds": options.minimum_interval_seconds is not None,
        # Turning it off is also giving it.
        "--fail-on-difference/--no-fail-on-difference": options.fail_on_difference is not None,
    }


def required_plan(stage: Stage, plan: Path | None) -> Path:
    """The ``--plan`` file, which ``stage`` needs. Raise a usage error when it was not given."""
    if plan is None:
        raise UsageError(f"The {stage_word(stage.value)} stage requires --plan.")
    return plan
