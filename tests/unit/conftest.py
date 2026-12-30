"""A record to work on: one plan-stage run, written by the pipeline with no evaluator available."""

from __future__ import annotations

from pathlib import Path

import pytest
from iltero_schemas.models.common.context_parts import Source
from iltero_schemas.models.common.scanners import ScannerRequirements
from iltero_schemas.opa import EVALUATOR_MEMORY_BYTES, EVALUATOR_TIMEOUT_SECONDS

from iltero.assurance.evaluation.evaluator import Sandbox
from iltero.assurance.iac.run import plan_stage
from iltero.assurance.iac.run.local_exceptions import ProjectExceptions
from iltero.assurance.iac.run.plan_inputs import PlanStageInputs
from iltero.assurance.iac.run.plan_scanners import RequirementSources
from iltero.assurance.iac.run.plan_stage import assure_plan
from iltero.assurance.iac.run.scanner_check_mappings import ProjectScannerCheckMapping
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.attribution import executor_of, scope_of
from iltero.assurance.run.origin import local_origin
from iltero.assurance.run.stage_scope import stage_scope_of, tool_opened_scope
from iltero.config.schema import BLOCK, ValuesKnownAfterDeployment
from iltero.core.validation import DEFAULT_UNIT
from tests.conftest import (
    FIXTURES,
    NO_PROJECT_FILE_SOURCES,
    STARTER_FILES,
    TERRAFORM,
    TERRAFORM_FIXTURES,
    own,
    own_copy,
)

# A commit that is not this repository's: a record is attributed, never guessed.
_SOURCE = Source.model_validate({"vcs": "git", "commit": {"sha": "c84e7a1" + "0" * 33}})


# A starter a project copies under its own id, so a record holds a rule of the project's as well as shipped ones.
OWN_RULE_OF = "ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED"


@pytest.fixture
def recorded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The ``--out`` directory of a run over the real plan fixture, with the starter assertions."""
    return record_plan_stage(tmp_path, monkeypatch, STARTER_FILES)


@pytest.fixture
def recorded_with_own_rule(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The same run, with a project's own copy of one starter as well."""
    project = tmp_path / "assertions"
    project.mkdir()
    (project / f"{own(OWN_RULE_OF)}.yaml").write_bytes(own_copy(OWN_RULE_OF))
    return record_plan_stage(tmp_path, monkeypatch, [*STARTER_FILES, project])


@pytest.fixture
def recorded_with_scans(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The same run, given the real Checkov and Trivy reports of the plan fixture's configuration."""
    return record_plan_stage(tmp_path, monkeypatch, STARTER_FILES, scans=SCANS)


# The real scanner reports of the plan fixture's configuration: Checkov over the plan, Trivy over the code.
SCANS = (
    ("checkov", FIXTURES / "iac" / "scanners" / "checkov-terraform-plan.json"),
    ("trivy", FIXTURES / "iac" / "scanners" / "trivy-config.json"),
)


def record_plan_stage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    assertion_paths: list[Path],
    *,
    scans: tuple[tuple[str, Path], ...] = (),
    plan: Path = TERRAFORM_FIXTURES / "plan-create.json",
    scanner_requirements: ScannerRequirements = (),
    requirement_sources: RequirementSources = NO_PROJECT_FILE_SOURCES,
    local_exceptions: ProjectExceptions | None = None,
    scanner_check_mapping: ProjectScannerCheckMapping | None = None,
    values_known_after_deployment: ValuesKnownAfterDeployment = BLOCK,
) -> Path:
    """Run the plan stage over the real plan fixture and return its ``--out`` directory."""
    monkeypatch.setattr(plan_stage, "resolve_opa", lambda override: None)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    scratch = state / "runs" / "plan-test"
    scratch.mkdir(mode=0o700, parents=True)
    out = tmp_path / "out"
    assure_plan(
        PlanStageInputs(
            plan=plan,
            saved_plan=None,
            iac_tool=TERRAFORM,
            assertion_paths=assertion_paths,
            custom_policy_paths=[],
            policy=policy_from_config(None),
            source=_SOURCE,
            project_directory=".",
            project_tree={"id": "7e3d5a1" + "0" * 33},
            scope=scope_of("production", None),
            executor=executor_of(),
            unit=DEFAULT_UNIT,
            out_dir=out,
            scratch=scratch,
            scratch_dir=state,
            opa_path=None,
            sandbox=Sandbox(timeout_seconds=EVALUATOR_TIMEOUT_SECONDS, memory_bytes=EVALUATOR_MEMORY_BYTES),
            stages=tool_opened_scope(stage_scope_of(None, "terraform")),
            units_file=None,
            origin=local_origin(advisory=False),
            scans=scans,
            scanner_check_mapping=scanner_check_mapping,
            scanner_requirements=scanner_requirements,
            requirement_sources=requirement_sources,
            scanner_cache=None,
            local_exceptions=local_exceptions,
            values_known_after_deployment=values_known_after_deployment,
        )
    )
    return out
