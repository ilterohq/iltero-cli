"""The captured Terraform applies, read by the Terraform readers, for every adapter test to share."""

from __future__ import annotations

from iltero.assurance.iac.adapters.terraform.apply import TerraformApplyDetail, load_apply_log
from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.adapters.terraform.state import load_state
from iltero.assurance.iac.readings import ApplyReading, PlanReading, StateReading
from tests.conftest import TERRAFORM_FIXTURES

# The folder of captured applies. Each apply is a plan, an apply log and a state with one name.
APPLY = TERRAFORM_FIXTURES / "apply"


def plan_reading(name: str) -> PlanReading:
    """The applied plan of the captured apply ``name``."""
    return load_plan(APPLY / f"{name}.plan.json")


def apply_reading(name: str) -> ApplyReading:
    """The apply log of the captured apply ``name``."""
    return load_apply_log(APPLY / f"{name}.apply.ndjson")


def state_reading(name: str) -> StateReading:
    """The state after the captured apply ``name``."""
    return load_state(APPLY / f"{name}.state.json")


def detail(log: ApplyReading) -> TerraformApplyDetail:
    """What only the Terraform reader keeps about an apply log: its counts and its unreadable lines."""
    assert isinstance(log.detail, TerraformApplyDetail)
    return log.detail
