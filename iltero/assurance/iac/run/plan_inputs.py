"""What the plan stage of ``iac check`` is given: the options and the project's settings, read and checked once.

Everything the stage reads from the project, such as its scanner check mapping and its exceptions file, is read and
checked here, before the stage writes anything. A run the server opened reads none of the project's settings. It
finds the scanners its run settings require in the cache here too, so a scanner that is missing or changed stops the
stage before it writes anything.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.context_parts import OrganizationScope, Source
from iltero_schemas.models.common.event import Executor
from iltero_schemas.models.common.scanners import ScannerRequirements
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.evaluation.evaluator import Sandbox
from iltero.assurance.iac.options import IacOptions, post_verify_options, required_plan
from iltero.assurance.iac.run.local_exceptions import ProjectExceptions, project_exceptions
from iltero.assurance.iac.run.plan_scanners import RequirementSources, members_of, requirement_sources_of
from iltero.assurance.iac.run.scanner_check_mappings import ProjectScannerCheckMapping, project_scanner_check_mapping
from iltero.assurance.iac.tool import IacTool
from iltero.assurance.run.attribution import executor_of, placement_of, project_tree_of, scope_of, source_of
from iltero.assurance.run.origin import RunOrigin
from iltero.assurance.run.record import units_file_record
from iltero.assurance.run.request import AssureRequest, refuse_unused
from iltero.assurance.run.stage_scope import (
    StageScope,
    stage_scope_of,
)
from iltero.assurance.scanners.pinned import InstalledScanner, pinned_scanner, this_host
from iltero.config.load import repository_of_current_folder
from iltero.config.schema import BLOCK, ValuesKnownAfterDeployment
from iltero.config.sources import (
    iac_scanner_requirements_of,
    local_exceptions_path,
    scanner_check_mapping_path,
    values_known_after_deployment_of,
)
from iltero.config.units import project_units
from iltero.core.cache import chosen_cache_dir

STAGE = Stage.PLAN


@dataclass(frozen=True)
class PlanStageInputs:
    """Everything the plan stage is given; the command resolves it, the pipeline never reads flags."""

    plan: Path
    saved_plan: Path | None
    # The IaC tool that wrote the plan.
    iac_tool: IacTool
    assertion_paths: list[Path]
    # Directories of hand-written policy, each with its own manifest.
    custom_policy_paths: list[Path]
    policy: RedactionPolicy
    source: Source
    # The project's folder relative to the repository's root, and its git tree at the commit.
    project_directory: str
    project_tree: dict[str, str]
    scope: OrganizationScope
    executor: Executor
    unit: str
    out_dir: Path
    scratch: Path
    scratch_dir: Path
    opa_path: Path | None
    sandbox: Sandbox
    # Which stages this unit's record expects, as the project declares them.
    stages: StageScope
    # The units file the project declares, as the run records it; ``None`` without one.
    units_file: dict[str, Any] | None
    # Who opened the run.
    origin: RunOrigin
    # One ``--scanner NAME --scanner-report PATH`` pair per report, in the order given.
    scans: tuple[tuple[str, Path], ...]
    # The project's own scanner check mapping, from the option or the project's configuration, read and checked before
    # anything is written. ``None`` without one.
    scanner_check_mapping: ProjectScannerCheckMapping | None
    # The groups of scanners the run requires, one scanner of each, from the option or the project's configuration.
    scanner_requirements: ScannerRequirements
    # Where each of those groups came from.
    requirement_sources: RequirementSources
    # In a run the server opened that requires scanners, the cache folder that holds them. Each one was found there
    # and checked against the pin. ``None`` otherwise: a run this CLI opened reads the reports the pipeline gives.
    scanner_cache: Path | None
    # The project's own exceptions, read and checked before anything is written. ``None`` without any.
    local_exceptions: ProjectExceptions | None
    # What the gate does with a check that read a value known only after the deployment.
    values_known_after_deployment: ValuesKnownAfterDeployment


def plan_inputs(request: AssureRequest, iac: IacOptions) -> PlanStageInputs:
    """Build the plan stage's inputs from the options. The commit and the environment are found here."""
    refuse_unused(
        STAGE,
        {
            "--apply-log": iac.apply_log,
            "--state": iac.state,
            "--state-unreadable": iac.state_unreadable,
            **post_verify_options(iac),
        },
    )
    origin = request.origin
    config = request.config
    # A run the server opened requires the scanners its run settings name, and never the project's.
    requirements = (
        iac_scanner_requirements_of(iac.scanners_required_by_option, config)
        if origin.terms.served is None
        else origin.terms.served.scanner_requirements
    )
    paths = origin.rules.paths(request.rule_options, required=True)
    placement = placement_of(request.repo)
    source = source_of(placement, scratch=request.scratch)
    origin.terms.check_source(source)
    environment = origin.terms.environment(request.environment, source, config)
    return PlanStageInputs(
        plan=required_plan(STAGE, iac.plan),
        saved_plan=iac.saved_plan,
        iac_tool=iac.tool,
        assertion_paths=paths.assertions,
        custom_policy_paths=paths.custom_policies,
        policy=request.policy,
        source=source,
        project_directory=placement.project_directory,
        project_tree=project_tree_of(placement, source.commit.sha, scratch=request.scratch),
        scope=scope_of(environment, origin.terms.served_environment),
        executor=executor_of(),
        unit=request.unit,
        out_dir=request.out_dir,
        scratch=request.scratch,
        scratch_dir=request.scratch_dir,
        opa_path=request.opa_path,
        sandbox=request.sandbox,
        stages=request.origin.terms.stage_scope(stage_scope_of(config, iac.tool.name)),
        units_file=units_file_record(project_units(config)),
        origin=origin,
        scans=request.scans,
        scanner_check_mapping=(
            _project_mapping(scanner_check_mapping_path(iac.scanner_check_mapping, config), request.repo)
            if origin.rules.reads_project_settings
            else None
        ),
        scanner_requirements=requirements,
        requirement_sources=requirement_sources_of(
            origin.terms.served is not None, iac.scanners_required_by_option, config
        ),
        scanner_cache=None if origin.terms.served is None else checked_scanner_cache(requirements, iac.cache_dir),
        local_exceptions=(
            _project_exceptions(local_exceptions_path(iac.local_exceptions, config), request.policy, request.repo)
            if origin.rules.reads_project_settings
            else None
        ),
        # A run the server opened blocks until its run settings say otherwise.
        values_known_after_deployment=(
            values_known_after_deployment_of(config) if origin.rules.reads_project_settings else BLOCK
        ),
    )


def _project_exceptions(path: Path | None, policy: RedactionPolicy, project: Path) -> ProjectExceptions | None:
    """The project's own exceptions, checked even when the run has no scanner report."""
    return None if path is None else project_exceptions(path, policy, project)


def _project_mapping(path: Path | None, project: Path) -> ProjectScannerCheckMapping | None:
    """The project's own scanner check mapping, checked even when the run has no scanner report, so a broken one is
    never silently ignored."""
    return None if path is None else project_scanner_check_mapping(path, project)


def checked_scanner_cache(requirements: ScannerRequirements, cache_dir: Path | None) -> Path | None:
    """The cache folder, after every scanner ``requirements`` name was found there and checked against the pin.
    ``None`` when the run requires no scanner: the cache is then never read.

    A stage never installs a scanner. One that is not in the cache stops the stage with exit 4, and one whose copy
    differs from the pin with exit 9, before the stage writes anything.
    """
    if not requirements:
        return None
    cache = chosen_cache_dir(cache_dir, repository=repository_of_current_folder())
    for tool in required_tools(requirements):
        installed_scanner(tool, cache)
    return cache


def required_tools(requirements: ScannerRequirements) -> list[str]:
    """Every scanner a group of ``requirements`` names, in order of name."""
    return sorted(members_of(requirements))


def installed_scanner(tool: str, cache: Path) -> InstalledScanner:
    """The pinned scanner ``tool`` from ``cache``, checked against the pin just now."""
    return pinned_scanner(tool).installed(this_host(), cache)
