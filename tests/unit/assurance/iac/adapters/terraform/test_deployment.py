"""What a Terraform deployment did: the three real applies, and every way the plan, the log and the state can disagree.

The shapes no real capture holds yet, and a log that lost messages, are in
``test_terraform_deployment_shapes.py``. The captured applies are read by the
loaders in this folder's ``conftest.py``.
"""

from __future__ import annotations

import dataclasses
from typing import Any

import pytest
from iltero_schemas.models.iac.tools.terraform import TerraformApplySummary

from iltero.assurance.iac.adapters.terraform.apply_hooks import DeleteHooks, LoggedChange
from iltero.assurance.iac.adapters.terraform.state import TerraformStateDetail
from iltero.assurance.iac.identity.candidates import Found, IdentityCandidates
from iltero.assurance.iac.readings import ApplyReading, DeploymentReading, StateReading
from iltero.core.exceptions import InvalidInputError
from tests.plan_digests import tool_run_deployment, tool_run_state
from tests.unit.assurance.iac.adapters.conftest import apply_reading, detail, plan_reading, state_reading

NOTHING = IdentityCandidates("registry.terraform.io/hashicorp/random", None, None, None, None)


def _read(name: str) -> DeploymentReading:
    return tool_run_deployment(plan_reading(name), apply_reading(name), state_reading(name))


def _outcomes(reading: DeploymentReading) -> dict[str, tuple[str, str]]:
    return {change.address: (change.action, change.outcome) for change in reading.apply.changes}


def _with_state(state: StateReading, *, add: tuple[str, ...] = (), drop: tuple[str, ...] = ()) -> StateReading:
    kept = [found for found in state.resources if found.address not in drop]
    grown = sorted([*kept, *(Found(address, NOTHING) for address in add)], key=lambda found: found.address)
    return dataclasses.replace(state, resources=tuple(grown))


# --- the three real applies ------------------------------------------------------------------------


def test_a_clean_create_applied_every_change() -> None:
    reading = _read("create")
    assert len(reading.apply.changes) == 11 and {o for _, o in _outcomes(reading).values()} == {"applied"}
    assert reading.departures == () and reading.apply.timing is not None
    assert reading.apply.outcomes_from == "apply_log"


def test_a_change_of_every_kind_is_read_as_it_happened() -> None:
    reading = _read("change")
    assert _outcomes(reading) == {
        'module.svc["worker"].terraform_data.instance[0]': ("delete", "applied"),
        'module.svc["worker"].terraform_data.instance[1]': ("delete", "applied"),
        "random_id.imported": ("no-op", "no_operation"),
        "random_id.kept_outside": ("forget", "no_operation"),
        "random_id.new_name": ("no-op", "no_operation"),
        "random_id.retired": ("delete", "applied"),
        "random_password.db": ("replace", "applied"),
        "terraform_data.config": ("update", "applied"),
    }
    by_address = {change.address: change for change in reading.apply.changes}
    assert by_address["random_id.new_name"].moved_from == "random_id.old_name"
    assert by_address["random_id.imported"].imported
    replaced = by_address["random_password.db"]
    assert replaced.required == replaced.completed == ["create", "delete"]


def test_what_left_the_state_is_named_with_how_it_left() -> None:
    assert [(d.address, d.removal) for d in _read("change").departures] == [
        ('module.svc["worker"].terraform_data.instance[0]', "deleted"),
        ('module.svc["worker"].terraform_data.instance[1]', "deleted"),
        ("random_id.kept_outside", "forgotten"),
        ("random_id.retired", "deleted"),
        ("random_password.db", "deleted"),
    ]


def test_an_errored_apply_is_read_as_it_happened_and_nothing_left() -> None:
    reading = _read("errored")
    assert _outcomes(reading) == {
        "local_file.unwritable": ("create", "errored"),
        "terraform_data.after_unwritable": ("create", "not_attempted"),
        "terraform_data.independent": ("create", "applied"),
    }
    assert reading.apply.tool_data.summary is None and reading.departures == ()


def test_a_change_that_errored_may_have_left_its_resource_marked_tainted_or_nothing() -> None:
    """The failed file write left nothing; had it left the file, Terraform would have marked it tainted."""
    tainted = TerraformStateDetail(tainted=frozenset({"local_file.unwritable"}), deposed_keys=frozenset())
    grown = dataclasses.replace(_with_state(state_reading("errored"), add=("local_file.unwritable",)), detail=tainted)
    assert (
        _outcomes(tool_run_deployment(plan_reading("errored"), apply_reading("errored"), grown))[
            "local_file.unwritable"
        ][1]
        == "errored"
    )


def test_a_failed_create_whose_object_the_state_holds_untainted_is_refused() -> None:
    grown = _with_state(state_reading("errored"), add=("local_file.unwritable",))
    with pytest.raises(InvalidInputError, match="says the create failed, but the state holds it untainted"):
        tool_run_deployment(plan_reading("errored"), apply_reading("errored"), grown)


def test_the_apply_names_the_log_it_was_read_from() -> None:
    reading, log = _read("change"), apply_reading("change")
    assert (reading.apply.source.digest, reading.apply.source.tool_version) == (log.source_digest, "1.14.0")


def test_the_apply_names_the_state_it_was_held_to_by_the_digest_it_was_given() -> None:
    named = tool_run_state(state_reading("change")).digest
    state = _read("change").apply.state
    assert (state.digest, state.digest_version) == (named.value, named.version) == (named.value, "redacted-1")
    assert state.tool_version == "1.14.0"


def test_lines_the_log_could_not_read_are_carried_so_the_run_can_say_so() -> None:
    log = apply_reading("change")
    log = dataclasses.replace(log, detail=dataclasses.replace(detail(log), noise_lines=2))
    apply = tool_run_deployment(plan_reading("change"), log, state_reading("change")).apply
    assert apply.tool_data.log_lines.other_output_lines == 2


# --- files of different applies --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("plan", "log", "state", "message"),
    [
        ("change", "errored", "change", "random_id.kept_outside: The apply log never planned this change"),
        ("errored", "change", "errored", "local_file.unwritable: The apply log never planned this change"),
        ("change", "change", "create", "The state does not show what the apply log says happened"),
        ("create", "create", "change", "The state does not show what the apply log says happened"),
        ("errored", "errored", "create", "random_id.imported: The state does not show"),
    ],
    ids=[
        "another apply's log misses a forget",
        "another apply's log misses a create",
        "a state from before: a deleted resource still there",
        "a state from later: a created resource gone",
        "a state from before: an unchanged resource missing",
    ],
)
def test_files_of_different_applies_are_refused(plan: str, log: str, state: str, message: str) -> None:
    with pytest.raises(InvalidInputError, match=message):
        tool_run_deployment(plan_reading(plan), apply_reading(log), state_reading(state))


def test_a_state_holding_a_resource_the_plan_does_not_name_is_refused() -> None:
    grown = _with_state(state_reading("change"), add=("aws_s3_bucket.another_environment",))
    with pytest.raises(InvalidInputError, match="holds resources that the applied plan does not name"):
        tool_run_deployment(plan_reading("change"), apply_reading("change"), grown)


def test_a_state_missing_an_unchanged_resource_is_refused() -> None:
    shrunk = _with_state(state_reading("change"), drop=("local_file.manifest",))
    with pytest.raises(InvalidInputError, match="local_file.manifest: The state does not show"):
        tool_run_deployment(plan_reading("change"), apply_reading("change"), shrunk)


def test_a_state_holding_a_create_never_attempted_is_refused() -> None:
    grown = _with_state(state_reading("errored"), add=("terraform_data.after_unwritable",))
    with pytest.raises(InvalidInputError, match="terraform_data.after_unwritable: The state does not show"):
        tool_run_deployment(plan_reading("errored"), apply_reading("errored"), grown)


def test_a_state_still_holding_a_renamed_resource_at_its_old_address_is_refused() -> None:
    grown = _with_state(state_reading("change"), add=("random_id.old_name",))
    with pytest.raises(InvalidInputError, match="does not agree with the applied plan"):
        tool_run_deployment(plan_reading("change"), apply_reading("change"), grown)


def test_a_rename_not_made_in_an_apply_that_did_not_finish_is_read_as_not_attempted() -> None:
    log = apply_reading("change")
    log = dataclasses.replace(log, detail=dataclasses.replace(detail(log), summary=None))
    moved_back = _with_state(state_reading("change"), add=("random_id.old_name",), drop=("random_id.new_name",))
    reading = tool_run_deployment(plan_reading("change"), log, moved_back)
    assert _outcomes(reading)["random_id.new_name"] == ("no-op", "not_attempted")


def test_a_forget_not_done_in_an_apply_that_did_not_finish_is_read_as_not_attempted() -> None:
    log = apply_reading("change")
    log = dataclasses.replace(log, detail=dataclasses.replace(detail(log), summary=None))
    kept = _with_state(state_reading("change"), add=("random_id.kept_outside",))
    assert _outcomes(tool_run_deployment(plan_reading("change"), log, kept))["random_id.kept_outside"] == (
        "forget",
        "not_attempted",
    )


def test_files_from_different_terraforms_are_refused() -> None:
    state = dataclasses.replace(state_reading("change"), tool_version="1.13.0")
    with pytest.raises(InvalidInputError, match="not written by one Terraform"):
        tool_run_deployment(plan_reading("change"), apply_reading("change"), state)


def test_a_plan_that_names_no_terraform_is_refused() -> None:
    plan = plan_reading("change")
    unnamed = dataclasses.replace(plan, tool_version=None)
    with pytest.raises(InvalidInputError, match="The applied plan names no Terraform version"):
        tool_run_deployment(unnamed, apply_reading("change"), state_reading("change"))


def test_a_state_holding_resources_that_names_no_terraform_is_refused() -> None:
    state = dataclasses.replace(state_reading("change"), tool_version=None)
    with pytest.raises(InvalidInputError, match="The state names no Terraform version"):
        tool_run_deployment(plan_reading("change"), apply_reading("change"), state)


@dataclasses.dataclass(frozen=True)
class _OtherToolsChange:
    """A change as another tool's apply log might show it."""

    address: str

    def as_dict(self) -> dict[str, Any]:
        return {"address": self.address}


def test_a_log_read_by_another_tools_adapter_is_refused() -> None:
    log = apply_reading("change")
    foreign = dataclasses.replace(log, changes=(*log.changes, _OtherToolsChange("random_id.retired")))
    with pytest.raises(InvalidInputError, match="The apply log was not read as a Terraform apply log"):
        tool_run_deployment(plan_reading("change"), foreign, state_reading("change"))


@dataclasses.dataclass(frozen=True)
class _OtherToolsApplyDetail:
    """What another tool's apply-log reader might keep."""

    def as_dict(self) -> dict[str, Any]:
        return {}


def test_a_log_whose_detail_another_tools_adapter_made_is_refused() -> None:
    foreign = dataclasses.replace(apply_reading("change"), detail=_OtherToolsApplyDetail())
    with pytest.raises(InvalidInputError, match="The apply log was not read as a Terraform apply log"):
        tool_run_deployment(plan_reading("change"), foreign, state_reading("change"))


@dataclasses.dataclass(frozen=True)
class _OtherToolsStateDetail:
    """What another tool's state reader might keep."""

    workspace: str


def test_a_state_read_by_another_tools_adapter_is_refused() -> None:
    foreign = dataclasses.replace(state_reading("change"), detail=_OtherToolsStateDetail("default"))
    with pytest.raises(InvalidInputError, match="The state was not read as a Terraform state"):
        tool_run_deployment(plan_reading("change"), apply_reading("change"), foreign)


def _log_with(log: ApplyReading, address: str, **fields: Any) -> ApplyReading:
    kept = [change for change in log.changes if change.address != address]
    empty: frozenset[str] = frozenset()
    nothing = DeleteHooks(planned=0, started=0, ids=(), completed=0, failed=0)
    added = LoggedChange(
        address, **{"started": empty, "completed": empty, "failed": empty, "deletes": nothing, **fields}
    )
    return dataclasses.replace(log, changes=tuple(sorted([*kept, added], key=lambda change: change.address)))


def test_a_log_that_names_another_change_for_a_resource_is_refused() -> None:
    log = _log_with(apply_reading("change"), "random_id.retired", log_action="update")
    with pytest.raises(InvalidInputError, match="random_id.retired: The apply log names a different change"):
        tool_run_deployment(plan_reading("change"), log, state_reading("change"))


def test_a_log_calling_an_import_a_rename_is_refused() -> None:
    log = _log_with(apply_reading("change"), "random_id.imported", log_action="move")
    with pytest.raises(InvalidInputError, match="random_id.imported: The apply log names a different change"):
        tool_run_deployment(plan_reading("change"), log, state_reading("change"))


def test_a_log_showing_an_operation_on_a_forget_is_refused() -> None:
    ran = frozenset({"delete"})
    log = _log_with(apply_reading("change"), "random_id.kept_outside", log_action="remove", started=ran, completed=ran)
    with pytest.raises(InvalidInputError, match="an operation the applied plan did not call for"):
        tool_run_deployment(plan_reading("change"), log, state_reading("change"))


def test_a_log_naming_a_change_the_plan_does_not_is_refused() -> None:
    log = _log_with(apply_reading("change"), "local_file.manifest", log_action="update")
    with pytest.raises(InvalidInputError, match="names changes that the applied plan does not"):
        tool_run_deployment(plan_reading("change"), log, state_reading("change"))


def test_a_forget_the_log_never_planned_is_refused() -> None:
    log = apply_reading("change")
    kept = tuple(change for change in log.changes if change.address != "random_id.kept_outside")
    with pytest.raises(InvalidInputError, match="random_id.kept_outside: The apply log never planned this change"):
        tool_run_deployment(plan_reading("change"), dataclasses.replace(log, changes=kept), state_reading("change"))


def test_counts_that_do_not_match_the_changes_are_refused() -> None:
    log = apply_reading("change")
    counts = TerraformApplySummary(added=1, changed=1, imported=1, removed=5)
    log = dataclasses.replace(log, detail=dataclasses.replace(detail(log), summary=counts))
    with pytest.raises(InvalidInputError, match="does not agree with the applied plan.*not what the changes show"):
        tool_run_deployment(plan_reading("change"), log, state_reading("change"))
