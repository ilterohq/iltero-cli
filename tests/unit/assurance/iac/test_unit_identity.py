"""The one entry point both commands use: a unit's identities from its state, and what the apply removed."""

from __future__ import annotations

from iltero_schemas.models.iac.resource_identities import PlanSource

from iltero.assurance.iac.adapters.terraform.identity import planned_departures
from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.adapters.terraform.state import load_state
from iltero.assurance.iac.identity.candidates import departures
from iltero.assurance.iac.identity.record import Removal
from iltero.assurance.iac.unit_identity import unit_identity
from tests.conftest import TERRAFORM_FIXTURES
from tests.plan_digests import tool_run_state
from tests.unit.assurance.iac.identity.conftest import QUIET_APPLY, applied_change

APPLY = TERRAFORM_FIXTURES / "apply"


def test_a_state_alone_lists_what_it_holds_and_leaves_removals_unchecked() -> None:
    state = load_state(APPLY / "change.state.json")
    named = tool_run_state(state)
    record = unit_identity(unit="root", read_from="state_file", state=named, removal=None)
    assert len(record.unresolved) == 8 and record.resolved == []
    assert {entry.reason for entry in record.unresolved} == {"no_resolver"}
    assert (record.sources.state.digest, record.sources.state.digest_version) == (named.digest.value, "redacted-1")
    assert record.sources.state.tool_version == "1.14.0"
    assert record.sources.plan is None and record.removed is None and record.removed_unresolved is None


def test_the_real_change_removes_what_its_plan_meant_to_and_says_how() -> None:
    planned = planned_departures(load_plan(APPLY / "change.plan.json"))
    applied = [
        applied_change('module.svc["worker"].terraform_data.instance[0]', "delete", ["delete"], "applied"),
        applied_change('module.svc["worker"].terraform_data.instance[1]', "delete", ["delete"], "applied"),
        applied_change("random_id.kept_outside", "forget", [], "no_operation"),
        applied_change("random_id.retired", "delete", ["delete"], "applied"),
        applied_change("random_password.db", "replace", ["create", "delete"], "applied"),
    ]
    removal = Removal(
        PlanSource(digest="sha256:" + "6" * 64, digest_version="redacted-1"), departures(planned, applied), QUIET_APPLY
    )
    record = unit_identity(
        unit="root",
        read_from="state_file",
        state=tool_run_state(load_state(APPLY / "change.state.json")),
        removal=removal,
    )
    assert record.removed_unresolved is not None
    assert [(entry.address, entry.removal) for entry in record.removed_unresolved] == [
        ('module.svc["worker"].terraform_data.instance[0]', "deleted"),
        ('module.svc["worker"].terraform_data.instance[1]', "deleted"),
        ("random_id.kept_outside", "forgotten"),
        ("random_id.retired", "deleted"),
        ("random_password.db", "deleted"),
    ]
