"""Terraform as an infrastructure-as-code tool.

This module joins the Terraform adapters into one ``IacTool``. The plan, the
apply log and the state each have their own reader module. One more module
holds the three to each other. The values below are the names the CLI
records for Terraform's files.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from iltero_schemas.models.iac.deployment import Apply, ChangeOutcome
from iltero_schemas.models.iac.markers import ApplyLogIncomplete, OutcomeUnknown
from iltero_schemas.models.iac.plan_relations import plan_configures
from iltero_schemas.models.iac.scanner_addresses import plan_resource_addresses
from iltero_schemas.models.iac.scanner_verdicts import plan_unknown_paths
from iltero_schemas.models.iac.tool_names import ADDRESS_SCHEMES
from iltero_schemas.models.iac.tool_names import IacTool as IacToolName
from iltero_schemas.models.iac.tools.terraform import TerraformIdentityData

from iltero.assurance.iac.adapters.terraform.apply import load_apply_log
from iltero.assurance.iac.adapters.terraform.backend import read_backend
from iltero.assurance.iac.adapters.terraform.deployment import read_deployment
from iltero.assurance.iac.adapters.terraform.name import TOOL_NAME
from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.adapters.terraform.refresh import load_refresh_plan
from iltero.assurance.iac.adapters.terraform.source import locate
from iltero.assurance.iac.adapters.terraform.state import TerraformStateDetail, load_state
from iltero.assurance.iac.adapters.terraform.values_after_apply import load_values_after_apply
from iltero.assurance.iac.readings import (
    ApplyReading,
    DeploymentReading,
    DigestedState,
    PlanReading,
    RefreshReading,
    StateReading,
    StateStore,
    ValuesAfterApply,
)
from iltero.assurance.iac.tool import ScannerPlan, SourceLine
from iltero.core.exceptions import InvalidInputError


class Terraform:
    """Terraform, read from ``terraform show -json``, ``terraform apply -json`` and a state file."""

    name: IacToolName = TOOL_NAME
    display_name: str = "Terraform"
    plan_json_command: str = "terraform show -json PLANFILE"
    saved_plan_command: str = "terraform plan -out PLANFILE"
    apply_log_command: str = "terraform apply -json PLANFILE"
    state_json_command: str = "terraform show -json"
    refresh_plan_command: str = "terraform plan -refresh-only -out PLANFILE, then terraform show -json PLANFILE"
    setup_command: str = "terraform init"
    subject_scheme: str = ADDRESS_SCHEMES[TOOL_NAME]
    address_fields: tuple[tuple[str, ...], ...] = (("address",), ("tool_data", "previous_address"))
    plan_collector: str = "terraform_plan"
    apply_collector: str = "terraform_apply"

    def read_plan(self, path: Path) -> PlanReading:
        """Read a ``terraform show -json`` file."""
        return load_plan(path)

    def read_apply_log(self, path: Path) -> ApplyReading:
        """Read the output of ``terraform apply -json``."""
        return load_apply_log(path)

    def read_state(self, path: Path) -> StateReading:
        """Read a Terraform state file."""
        return load_state(path)

    def read_values_after_apply(self, path: Path, addresses: Iterable[str]) -> ValuesAfterApply:
        """The values a Terraform state file holds for each of ``addresses``."""
        return load_values_after_apply(path, addresses)

    def read_refresh_plan(self, path: Path) -> RefreshReading:
        """Read a refresh-only plan, as ``terraform show -json`` writes one."""
        return load_refresh_plan(path)

    def read_state_store(self, directory: Path, environ: Mapping[str, str]) -> StateStore:
        """The backend ``terraform init`` recorded for the directory."""
        return read_backend(directory, environ)

    def set_aside_deletes(self, apply: Apply) -> list[tuple[str, ChangeOutcome | OutcomeUnknown]]:
        """The deletes of deposed objects: old copies a replacement set aside."""
        return [(entry.address, entry.outcome) for entry in apply.tool_data.deposed]

    def errors_reported(self, apply: Apply) -> int:
        """The error diagnostics of the apply log, which Terraform writes only when the apply failed."""
        return apply.tool_data.errors_reported

    def log_cut_short(self, apply: Apply) -> bool:
        """Whether the apply log holds neither Terraform's counts nor an error, with which it ends every log."""
        return isinstance(apply.tool_data.summary, ApplyLogIncomplete)

    def identity_tool_data(self, state: StateReading, apply: Apply | None) -> TerraformIdentityData:
        """How many deposed objects the state holds, and how many the apply deleted when there was one."""
        if not isinstance(state.detail, TerraformStateDetail):
            raise InvalidInputError("The state was not read as a Terraform state.")
        return TerraformIdentityData(
            tool=self.name,
            deposed_deleted=None if apply is None else apply.tool_data.destroyed,
            deposed_remaining=len(state.detail.deposed_keys),
        )

    def read_deployment(self, plan: PlanReading, log: ApplyReading, state: DigestedState | None) -> DeploymentReading:
        """Hold a Terraform plan, apply log and, when it was read, state to each other, and say what the apply did."""
        return read_deployment(plan, log, state)

    def resource_data_after_deployment(self, tool_data: Mapping[str, Any]) -> dict[str, Any]:
        """The plan's data about a resource with both lists about its unknown arguments empty."""
        return {**tool_data, "arguments_left_out": [], "arguments_that_refer_to_a_resource": []}

    def scanner_plan(self, digest: str, kept_plan: object) -> ScannerPlan:
        """The plan's managed resources, whatever their action, found the same way a reader of the record finds them.

        A plan that does not list its resource changes as Terraform writes them raises ``ValueError``.
        """
        changes = kept_plan.get("resource_changes") if isinstance(kept_plan, dict) else None
        if not isinstance(changes, list):
            raise ValueError("is not a Terraform plan with a list of resource changes")
        unknown: dict[str, list[str]] = {}
        for change in changes:
            if not isinstance(change, dict) or change.get("mode") != "managed":
                continue
            address, body = change.get("address"), change.get("change")
            if not isinstance(address, str) or not isinstance(body, dict):
                raise ValueError("lists a managed resource change without its address or its change")
            unknown[address] = plan_unknown_paths(body.get("after_unknown"))
        return ScannerPlan(digest, plan_resource_addresses(kept_plan), plan_configures(kept_plan), unknown)

    def locate(self, directory: Path, addresses: Iterable[str], boundary: Path) -> dict[str, SourceLine]:
        """The ``resource`` or ``data`` block of each address in the unit's .tf files, following local modules."""
        return locate(directory, addresses, boundary)
