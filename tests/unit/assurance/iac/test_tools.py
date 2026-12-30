"""The registry of infrastructure-as-code tools, and the values the CLI records for Terraform."""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Iterable, Mapping
from pathlib import Path

import pytest
from iltero_schemas.models.common.vocabulary import SCHEME_UNIT as UNIT_SCHEME
from iltero_schemas.models.iac.deployment import Apply, ChangeOutcome
from iltero_schemas.models.iac.markers import OutcomeUnknown
from iltero_schemas.models.iac.tool_names import ADDRESS_SCHEMES
from iltero_schemas.models.iac.tool_names import IAC_TOOLS as SCHEMA_IAC_TOOLS
from iltero_schemas.models.iac.tools.variants import IdentityToolData

from iltero.assurance.iac.adapters.terraform.apply import load_apply_log
from iltero.assurance.iac.adapters.terraform.backend import read_backend
from iltero.assurance.iac.adapters.terraform.deployment import read_deployment
from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.adapters.terraform.state import load_state
from iltero.assurance.iac.adapters.terraform.tool import Terraform
from iltero.assurance.iac.context.plan import plan_facts
from iltero.assurance.iac.readings import (
    ApplyReading,
    DeploymentReading,
    DigestedState,
    PlanReading,
    StateReading,
    StateStore,
    ValuesAfterApply,
)
from iltero.assurance.iac.tools import (
    _TOOLS,
    DEFAULT_IAC_TOOL,
    IAC_TOOLS,
    _registry,
    plan_tool_of,
    project_tool,
    tool_named,
)
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.config.load import LoadedConfig
from iltero.config.schema import ProjectConfig
from iltero.core.exceptions import IntegrityError, InvalidInputError, UsageError
from tests.conftest import TERRAFORM, TERRAFORM_FIXTURES
from tests.plan_digests import tool_run_state


class TestRegistry:
    def test_every_tool_is_registered_once_under_its_name(self) -> None:
        assert len(IAC_TOOLS) == len(_TOOLS)
        assert all(key == tool.name for key, tool in IAC_TOOLS.items())

    def test_every_tool_names_a_resource_by_the_scheme_the_contract_gives_its_plan_addresses(self) -> None:
        """A reader of a record finds a subject's plan address by the contract's scheme, and the stage by the tool's.
        The two must agree, or a reader would not find the resource an exception names."""
        assert all(tool.subject_scheme == ADDRESS_SCHEMES[name] for name, tool in IAC_TOOLS.items())

    def test_two_tools_with_one_name_are_refused(self) -> None:
        with pytest.raises(ValueError, match="two IaC tools have the name 'fake'"):
            _registry((_Fake(), _Fake(subject_scheme="other_resource")))

    def test_two_tools_with_one_subject_scheme_are_refused(self) -> None:
        with pytest.raises(ValueError, match="the subject scheme 'fake_resource' of 'other' is taken"):
            _registry((_Fake(), _Fake(name="other")))

    def test_a_tool_that_takes_the_units_scheme_is_refused(self) -> None:
        with pytest.raises(ValueError, match=f"the subject scheme '{UNIT_SCHEME}' of 'fake' is taken"):
            _registry((_Fake(subject_scheme=UNIT_SCHEME),))

    def test_the_default_tool_is_terraform_and_registered(self) -> None:
        assert DEFAULT_IAC_TOOL == Terraform.name
        assert DEFAULT_IAC_TOOL in IAC_TOOLS


class TestToolNamed:
    def test_the_tool_a_record_names_is_found(self) -> None:
        assert tool_named("terraform") is TERRAFORM

    def test_a_tool_this_build_cannot_read_is_an_input_it_cannot_read(self) -> None:
        with pytest.raises(
            InvalidInputError, match="names the IaC tool 'pulumi', which this version of the CLI cannot read"
        ):
            tool_named("pulumi")


class TestPlanToolOf:
    def test_the_tool_that_collected_a_kept_plan_is_found(self) -> None:
        assert plan_tool_of("terraform", ["iltero", TERRAFORM.plan_collector, "checkov"]) is TERRAFORM

    def test_a_record_that_keeps_no_plan_from_its_tool_is_damaged(self) -> None:
        with pytest.raises(IntegrityError, match="keeps no plan that this tool collected"):
            plan_tool_of("terraform", ["iltero", "other_plan"])


def test_every_registered_tool_is_one_the_contract_names_with_its_address_scheme() -> None:
    for name, tool in IAC_TOOLS.items():
        assert name in SCHEMA_IAC_TOOLS
        assert tool.subject_scheme == ADDRESS_SCHEMES[name]


def test_terraform_records_the_names_it_always_has() -> None:
    """These values are written into every context and record, so they must not change."""
    assert (TERRAFORM.name, TERRAFORM.subject_scheme) == ("terraform", "terraform_address")
    assert (TERRAFORM.plan_collector, TERRAFORM.apply_collector) == ("terraform_plan", "terraform_apply")


def test_the_terraform_tool_reads_what_its_adapters_read() -> None:
    apply = TERRAFORM_FIXTURES / "apply"
    plan, log, state = apply / "create.plan.json", apply / "create.apply.ndjson", apply / "create.state.json"
    assert TERRAFORM.read_plan(plan).document == load_plan(plan).document
    assert TERRAFORM.read_apply_log(log).as_dict() == load_apply_log(log).as_dict()
    assert TERRAFORM.read_state(state) == load_state(state)
    backend = TERRAFORM_FIXTURES / "backend" / "http"
    assert TERRAFORM.read_state_store(backend, {}) == read_backend(backend, {})


def test_the_terraform_tool_holds_the_three_files_to_each_other_as_its_adapter_does() -> None:
    apply = TERRAFORM_FIXTURES / "apply"
    plan = load_plan(apply / "change.plan.json")
    log = load_apply_log(apply / "change.apply.ndjson")
    state = tool_run_state(load_state(apply / "change.state.json"))
    assert TERRAFORM.read_deployment(plan, log, state) == read_deployment(plan, log, state)


def test_the_facts_of_a_plan_carry_the_tool_they_were_given() -> None:
    reading = load_plan(TERRAFORM_FIXTURES / "plan-create.json")
    facts = plan_facts(reading, TERRAFORM, policy_from_config(None), digests=TOOL_RUN_DIGESTS, saved_plan=None)
    assert facts.iac_tool is TERRAFORM


@dataclasses.dataclass(frozen=True)
class _Fake:
    """A tool that reads nothing."""

    name: str = "fake"
    display_name: str = "Fake"
    plan_json_command: str = "fake plan"
    saved_plan_command: str = "fake save"
    apply_log_command: str = "fake apply"
    state_json_command: str = "fake state"
    setup_command: str = "fake setup"
    subject_scheme: str = "fake_resource"
    address_fields: tuple[tuple[str, ...], ...] = (("address",),)
    plan_collector: str = "fake_plan"
    apply_collector: str = "fake_apply"

    def read_plan(self, path: Path) -> PlanReading:
        raise NotImplementedError

    def read_apply_log(self, path: Path) -> ApplyReading:
        raise NotImplementedError

    def read_state(self, path: Path) -> StateReading:
        raise NotImplementedError

    def read_values_after_apply(self, path: Path, addresses: Iterable[str]) -> ValuesAfterApply:
        raise NotImplementedError

    def read_state_store(self, directory: Path, environ: Mapping[str, str]) -> StateStore:
        raise NotImplementedError

    def set_aside_deletes(self, apply: Apply) -> list[tuple[str, ChangeOutcome | OutcomeUnknown]]:
        return []

    def errors_reported(self, apply: Apply) -> int:
        return 0

    def log_cut_short(self, apply: Apply) -> bool:
        return False

    def identity_tool_data(self, state: StateReading, apply: Apply | None) -> IdentityToolData:
        raise NotImplementedError

    def read_deployment(self, plan: PlanReading, log: ApplyReading, state: DigestedState | None) -> DeploymentReading:
        raise NotImplementedError


def test_a_project_without_a_configuration_reads_the_default_tool() -> None:
    assert project_tool(None) is IAC_TOOLS[DEFAULT_IAC_TOOL]


def test_a_project_reads_the_tool_its_configuration_names() -> None:
    config = LoadedConfig(Path("/p"), Path("/p/.iltero/config.yml"), "sha256:" + "0" * 64, _config("terraform"))
    assert project_tool(config) is IAC_TOOLS["terraform"]


def test_a_project_that_names_no_iac_tool_cannot_check_an_iac_change() -> None:
    """A project that checks only images names no IaC tool. An IaC check refuses it rather than guess one."""
    config = LoadedConfig(Path("/p"), Path("/p/.iltero/config.yml"), "sha256:" + "0" * 64, _config(None))
    with pytest.raises(
        UsageError, match=re.escape(f"{config.path}: The project names no infrastructure-as-code (IaC) tool")
    ):
        project_tool(config)


def test_a_tool_the_contract_names_but_this_build_cannot_read_is_an_input_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = LoadedConfig(Path("/p"), Path("/p/.iltero/config.yml"), "sha256:" + "0" * 64, _config("terraform"))
    monkeypatch.setattr("iltero.assurance.iac.tools.IAC_TOOLS", {})
    with pytest.raises(InvalidInputError, match=re.escape(f"{config.path}: iac_tool names 'terraform', which this")):
        project_tool(config)


def _config(iac_tool: str | None) -> ProjectConfig:
    return ProjectConfig.model_validate(
        {
            "version": 1,
            **({} if iac_tool is None else {"iac_tool": iac_tool}),
            "assertions": {
                "paths": ["rules"],
                "include_starter_assertions": False,
                "custom_policies": [],
                "scanner_check_mapping": None,
                "iac_scanner_requirements": [],
                "image_scanner_requirements": [],
                "local_exceptions": None,
                "values_known_after_deployment": "postpone",
            },
            "redaction": {"additional_paths": [], "exempt_paths": []},
            "environments": {},
            "stages": {"out_of_scope": []},
        }
    )
