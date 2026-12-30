"""The runtime check of deployed resources: a check run on a developer's machine, whose runtime stage is its only
stage.

The files the pipeline gave are the scanner's report, or the statement that the scanner wrote none. Everything is
read and checked before a file is written, so a mistake is found before a run is opened.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Final

from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.change_types.protocol import StageRunner
from iltero.assurance.iac.run.scanner_check_mappings import ProjectScannerCheckMapping
from iltero.assurance.iac.runtime.check.stage import RuntimeCheckInputs, assure_runtime_check
from iltero.assurance.run.attribution import executor_of, placement_of, project_tree_of, source_of
from iltero.assurance.run.record import units_file_record
from iltero.assurance.run.request import AssureRequest, refuse_unused
from iltero.assurance.run.stage import AssureOutcome
from iltero.config.units import project_units
from iltero.core.exceptions import UsageError


@dataclass(frozen=True)
class RuntimeCheckFiles:
    """What the pipeline gave about the deployed resources, as the command read it."""

    # The scanner that read the deployed resources.
    scanner: str
    # The report the scanner wrote. ``None`` when the pipeline says the scanner wrote none.
    report: Path | None
    # The project's own scanner check mapping, read and checked. ``None`` without one.
    scanner_check_mapping: ProjectScannerCheckMapping | None


def runtime_inputs(request: AssureRequest, files: RuntimeCheckFiles) -> RuntimeCheckInputs:
    """Build the stage's inputs from the files the pipeline gave and the request.

    A runtime check has no advisory mode and reads one report, which ``files`` names. The stage refuses hand-written
    policy declared for the runtime stage, because the scanner decides its results. A run the server opened is not
    supported yet.
    """
    refuse_unused(Stage.RUNTIME, {"--advisory": request.advisory, "--scanner-report": request.scans})
    origin = request.origin
    if origin.terms.served is not None:
        raise UsageError("A runtime check cannot run in a run the server opened.")
    paths = origin.rules.paths(request.rule_options, required=True)
    placement = placement_of(request.repo)
    source = source_of(placement, scratch=request.scratch)
    return RuntimeCheckInputs(
        scanner=files.scanner,
        report=files.report,
        scanner_check_mapping=files.scanner_check_mapping,
        assertion_paths=paths.assertions,
        custom_policy_paths=paths.custom_policies,
        opa_path=request.opa_path,
        policy=request.policy,
        source=source,
        project_directory=placement.project_directory,
        project_tree=project_tree_of(placement, source.commit.sha, scratch=request.scratch),
        environment=origin.terms.environment(request.environment, source, request.config),
        executor=executor_of(),
        unit=request.unit,
        out_dir=request.out_dir,
        scratch=request.scratch,
        units_file=units_file_record(project_units(request.config)),
        signing_keys_source=request.signing_keys_source,
    )


def _runtime(request: AssureRequest, files: RuntimeCheckFiles) -> AssureOutcome:
    return assure_runtime_check(runtime_inputs(request, files))


class IacRuntimeCheckChange:
    """The adapter for a runtime check of deployed resources. It has one stage, the runtime stage."""

    stages: Final[Mapping[Stage, StageRunner[RuntimeCheckFiles]]] = MappingProxyType({Stage.RUNTIME: _runtime})
