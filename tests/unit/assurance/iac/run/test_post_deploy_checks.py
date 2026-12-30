"""The checks that can stop post-deploy before it evaluates anything, one rule at a time."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import TypeVar

import pytest
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.event import Executor
from iltero_schemas.models.common.pipeline_definitions import AllowedPipelineDefinition

from iltero.assurance.evaluation.evaluator import Sandbox
from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.adapters.terraform.tool import Terraform
from iltero.assurance.iac.context.deployment import identity_block
from iltero.assurance.iac.readings import ApplyReading, PlanReading, StateReading
from iltero.assurance.iac.run.post_deploy_checks import (
    HIDDEN_ADDRESS,
    Applied,
    PostDeployInputs,
    apply_started,
    comparable,
    covered_by_the_plan,
    diagnostics_shown,
    mask,
    read_apply,
    same_tool,
)
from iltero.assurance.iac.unit_identity import unit_identity
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.layout import CAR_FILE, OutLayout
from iltero.assurance.run.origin import local_origin
from iltero.assurance.run.prior import scope_of_record
from iltero.assurance.run.served_environment import ServedEnvironment
from iltero.assurance.run.stage_scope import stage_scope_of, tool_opened_scope
from iltero.config.schema import RedactionConfig
from iltero.core.exceptions import IntegrityError, InvalidInputError
from tests.conftest import TERRAFORM, TERRAFORM_FIXTURES
from tests.plan_digests import tool_run_plan_digest

APPLY = TERRAFORM_FIXTURES / "apply"
POLICY = policy_from_config(None)


def _inputs(tmp_path: Path, name: str) -> PostDeployInputs:
    return PostDeployInputs(
        applied_plan=APPLY / f"{name}.plan.json",
        saved_plan=None,
        apply_log=APPLY / f"{name}.apply.ndjson",
        state=APPLY / f"{name}.state.json",
        iac_tool=TERRAFORM,
        environment=None,
        assertion_paths=[],
        custom_policy_paths=[],
        policy=POLICY,
        executor=Executor(type="human", provider="local", ci_run_id=None),
        unit="root",
        out_dir=tmp_path / "out",
        scratch=tmp_path / "scratch",
        scratch_dir=tmp_path / "state",
        opa_path=None,
        sandbox=Sandbox(timeout_seconds=1.0, memory_bytes=None),
        stages=tool_opened_scope(stage_scope_of(None, "terraform")),
        units_file=None,
        origin=local_origin(advisory=False),
    )


def _applied(tmp_path: Path, name: str) -> Applied:
    return read_apply(_inputs(tmp_path, name), OutLayout(tmp_path / "out", "root"), None)


@pytest.fixture
def evaluated(recorded: Path) -> CAR:
    return CAR.model_validate(json.loads((recorded / "units" / "root" / CAR_FILE).read_bytes()))


def test_a_hidden_address_is_masked_whole_even_inside_a_longer_one() -> None:
    hidden = frozenset({"module.a.aws_s3_bucket.logs", "module.a"})
    message = "module.a.aws_s3_bucket.logs: The state does not show it; module.a too"
    assert mask(message, hidden) == f"{HIDDEN_ADDRESS}: The state does not show it; {HIDDEN_ADDRESS} too"


def test_an_apply_that_ran_nothing_has_no_start_to_check(tmp_path: Path) -> None:
    apply = _applied(tmp_path, "create").reading.apply
    nothing_ran = apply.model_copy(update={"timing": None, "changes": []})
    assert apply_started(nothing_ran) is None


def test_an_apply_that_ran_something_must_say_when_it_started(tmp_path: Path) -> None:
    apply = _applied(tmp_path, "create").reading.apply
    assert apply.timing is not None and apply_started(apply) == apply.timing.started_at
    with pytest.raises(InvalidInputError, match="no time at which the apply started"):
        apply_started(apply.model_copy(update={"timing": None}))


def test_plans_digested_by_different_versions_are_refused(tmp_path: Path, evaluated: CAR) -> None:
    applied = tool_run_plan_digest(load_plan(TERRAFORM_FIXTURES / "plan-create.json"))
    other_rule = dataclasses.replace(applied, version="0")
    comparable(evaluated, applied, _inputs(tmp_path, "create"))
    with pytest.raises(InvalidInputError, match="Different versions of iltero computed the two plan digests"):
        comparable(evaluated, other_rule, _inputs(tmp_path, "create"))


def test_files_of_another_tool_than_the_plan_stage_read_are_refused(tmp_path: Path, evaluated: CAR) -> None:
    applied = tool_run_plan_digest(load_plan(TERRAFORM_FIXTURES / "plan-create.json"))
    # Only one tool exists yet, so the digest is given a tool name no reader writes.
    other_tool = dataclasses.replace(applied, tool="another")  # type: ignore[arg-type]
    with pytest.raises(InvalidInputError, match="The plan stage read a terraform plan"):
        comparable(evaluated, other_tool, _inputs(tmp_path, "create"))


def test_a_record_that_names_no_environment_cannot_place_a_later_stage(evaluated: CAR) -> None:
    no_environment = evaluated.model_copy(
        update={"subject": evaluated.subject.model_copy(update={"environment": None})}
    )
    with pytest.raises(InvalidInputError, match="names no environment"):
        scope_of_record(no_environment, None)


def test_an_apply_log_message_about_a_hidden_resource_is_refused(tmp_path: Path) -> None:
    applied = _applied(tmp_path, "errored")
    diagnostics_shown(applied)
    named = {diagnostic.address for diagnostic in applied.log.diagnostics if diagnostic.address is not None}
    with pytest.raises(InvalidInputError, match="reports on a resource whose address the redaction policy hides"):
        diagnostics_shown(dataclasses.replace(applied, hidden=frozenset(named)))


def test_identities_that_name_a_hidden_resource_are_refused(tmp_path: Path) -> None:
    applied = _applied(tmp_path, "create")
    identity = unit_identity(unit="root", read_from="state_file", state=applied.state, removal=None)
    assert identity_block(identity, frozenset(), applied.plan, POLICY)["sources"]
    unchanged = identity.unresolved[0].address
    with pytest.raises(InvalidInputError, match="holds a resource whose address the redaction policy hides"):
        identity_block(identity, frozenset({unchanged}), applied.plan, POLICY)


def test_an_apply_log_summary_that_quotes_a_hidden_address_is_refused(tmp_path: Path) -> None:
    applied = _applied(tmp_path, "errored")
    (diagnostic, *_) = applied.log.diagnostics
    quoting = dataclasses.replace(diagnostic, summary="failed on module.secret_team.aws_s3_bucket.x", address=None)
    log = dataclasses.replace(applied.log, diagnostics=(quoting,))
    hidden = frozenset({"module.secret_team.aws_s3_bucket.x"})
    with pytest.raises(InvalidInputError, match="reports on a resource whose address the redaction policy hides"):
        diagnostics_shown(dataclasses.replace(applied, log=log, hidden=hidden))


def test_identities_outside_a_targeted_plan_are_refused_when_the_policy_hides_by_path(tmp_path: Path) -> None:
    applied = _applied(tmp_path, "create")
    identity = {"unresolved": [{"address": "terraform_data.not_in_the_plan", "reason": "type_not_verified"}]}
    covered_by_the_plan(applied, POLICY, identity)  # no configured paths: redaction's value rules are enough
    by_path = policy_from_config(RedactionConfig(additional_paths=["input"], exempt_paths=[]))
    with pytest.raises(InvalidInputError, match="cannot check the addresses of those resources"):
        covered_by_the_plan(applied, by_path, identity)


_Reading = TypeVar("_Reading", PlanReading, ApplyReading, StateReading)


def _named(reading: _Reading, another: bool) -> _Reading:
    return dataclasses.replace(reading, tool="another") if another else reading


@pytest.mark.parametrize("another", [(True, False, False), (False, True, False), (False, False, True)])
def test_readings_that_do_not_all_name_the_reconciling_tool_are_refused(
    tmp_path: Path, another: tuple[bool, bool, bool]
) -> None:
    """Each reading names the tool that read it. All three must name the tool that holds them to each other."""
    applied = _applied(tmp_path, "create")
    plan, log, state = (
        _named(applied.plan, another[0]),
        _named(applied.log, another[1]),
        _named(applied.state.reading, another[2]),
    )
    with pytest.raises(InvalidInputError, match="were not all read as terraform files"):
        same_tool(TERRAFORM, plan, log, state)


class _StateReadAsAnotherTool(Terraform):
    def read_state(self, path: Path) -> StateReading:
        return dataclasses.replace(super().read_state(path), tool="another")


def test_post_deploy_refuses_readings_of_another_tool_before_it_holds_them_to_each_other(tmp_path: Path) -> None:
    inputs = dataclasses.replace(_inputs(tmp_path, "create"), iac_tool=_StateReadAsAnotherTool())
    with pytest.raises(InvalidInputError, match="were not all read as terraform files"):
        read_apply(inputs, OutLayout(tmp_path / "out", "root"), None)


@pytest.mark.parametrize("another", [(True, False), (False, True)], ids=["plan", "apply log"])
def test_without_the_state_the_plan_and_the_log_must_name_the_reconciling_tool(
    tmp_path: Path, another: tuple[bool, bool]
) -> None:
    applied = _applied(tmp_path, "create")
    plan, log = _named(applied.plan, another[0]), _named(applied.log, another[1])
    with pytest.raises(InvalidInputError, match="The applied plan and the apply log were not all read as terraform"):
        same_tool(TERRAFORM, plan, log, None)


def test_a_change_that_needs_no_operation_and_stays_unknown_is_not_an_operation_that_ran() -> None:
    """Without the state, a rename, an import or a forget stays unknown. None of them runs an operation."""
    apply = TERRAFORM.read_deployment(
        load_plan(APPLY / "change.plan.json"), TERRAFORM.read_apply_log(APPLY / "change.apply.ndjson"), None
    ).apply
    unchanged = [change for change in apply.changes if not change.required]
    assert unchanged and apply_started(apply.model_copy(update={"changes": unchanged, "timing": None})) is None


def test_a_later_stage_whose_server_says_otherwise_about_production_than_the_record_is_refused(evaluated: CAR) -> None:
    """The record states whether its environment is production, so a stage the server serves must agree with it."""
    environment = evaluated.subject.environment
    assert environment is not None
    served = evaluated.model_copy(
        update={
            "subject": evaluated.subject.model_copy(
                update={
                    "environment": environment.model_copy(
                        update={"production": True, "allowed_pipeline_definitions": []}
                    )
                }
            )
        }
    )
    assert scope_of_record(served, ServedEnvironment(environment.name, True, ())).environment is not None
    with pytest.raises(IntegrityError, match="but the record this stage extends says otherwise"):
        scope_of_record(served, ServedEnvironment(environment.name, False, ()))


def test_a_later_stage_whose_server_names_other_allowed_pipeline_definitions_than_the_record_is_refused(
    evaluated: CAR,
) -> None:
    environment = evaluated.subject.environment
    assert environment is not None
    served = evaluated.model_copy(
        update={
            "subject": evaluated.subject.model_copy(
                update={
                    "environment": environment.model_copy(
                        update={"production": True, "allowed_pipeline_definitions": []}
                    )
                }
            )
        }
    )
    other = (
        AllowedPipelineDefinition(repository="acme/app", path=".github/workflows/deploy.yml", ref="main", commit=None),
    )
    with pytest.raises(IntegrityError, match="list of pipeline definitions"):
        scope_of_record(served, ServedEnvironment(environment.name, True, other))


def test_a_later_stage_whose_server_names_the_same_allowed_pipeline_definitions_as_the_record_is_accepted(
    evaluated: CAR,
) -> None:
    environment = evaluated.subject.environment
    assert environment is not None
    allowed = AllowedPipelineDefinition(
        repository="acme/app", path=".github/workflows/deploy.yml", ref="main", commit=None
    )
    served = evaluated.model_copy(
        update={
            "subject": evaluated.subject.model_copy(
                update={
                    "environment": environment.model_copy(
                        update={"production": True, "allowed_pipeline_definitions": [allowed]}
                    )
                }
            )
        }
    )
    scope = scope_of_record(served, ServedEnvironment(environment.name, True, (allowed,)))
    assert scope.environment is not None
