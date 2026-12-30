"""What a Terraform deployment did when the pipeline says Terraform could not read the state after the apply.

Every case reads a real captured apply without its state, or a copy of its
log changed in memory and written to a temporary folder. The fixture files
themselves are never changed.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.iac.deployment import AppliedChange

from iltero.assurance.iac.adapters.terraform.apply import load_apply_log
from iltero.assurance.iac.readings import ApplyReading, DeploymentReading
from iltero.assurance.iac.settled import STATE_NOT_READ, UNSETTLED
from iltero.core.exceptions import InvalidInputError
from tests.plan_digests import tool_run_deployment
from tests.unit.assurance.iac.adapters.conftest import APPLY, apply_reading, detail, plan_reading

CAPTURED = ["create", "change", "errored", "deposed-cleared", "deposed-left", "deposed-lone"]
# Where Terraform's module mark ends on each line, so a cut line still reads as one of Terraform's own.
_MARK = '"@module":"terraform.ui"'


def _without_state(name: str, log: ApplyReading | None = None) -> DeploymentReading:
    return tool_run_deployment(plan_reading(name), apply_reading(name) if log is None else log, None)


def _log_with(tmp_path: Path, name: str, *, cut: tuple[int, ...] = (), lost: tuple[int, ...] = ()) -> ApplyReading:
    """The real log ``name`` with lines cut just after Terraform's mark, or lost with nothing left."""
    lines = (APPLY / f"{name}.apply.ndjson").read_text(encoding="utf-8").splitlines(keepends=True)
    kept = [
        line[: line.index(_MARK) + len(_MARK)] + "\n" if number in cut else line
        for number, line in enumerate(lines, 1)
        if number not in lost
    ]
    path = tmp_path / "apply.ndjson"
    path.write_text("".join(kept), encoding="utf-8")
    return load_apply_log(path)


def _change_of(reading: DeploymentReading, address: str) -> AppliedChange:
    return next(change for change in reading.apply.changes if change.address == address)


@pytest.mark.parametrize("name", CAPTURED)
def test_every_captured_apply_reads_without_its_state_and_says_the_state_was_not_read(name: str) -> None:
    reading = _without_state(name)
    apply = reading.apply
    assert (apply.state, apply.outcomes_from, apply.state_read) == (STATE_NOT_READ, "apply_log_alone", False)
    assert {change.outcome_from for change in apply.changes} <= {"apply_log_alone", "none"}
    # Only the state shows what left it.
    assert reading.departures == ()


def test_what_the_log_saw_end_is_the_log_s_word_alone() -> None:
    reading = _without_state("errored")
    outcomes = {change.address: (change.outcome_from, change.outcome) for change in reading.apply.changes}
    assert outcomes == {
        "local_file.unwritable": ("apply_log_alone", "errored"),
        "terraform_data.after_unwritable": ("apply_log_alone", "not_attempted"),
        "terraform_data.independent": ("apply_log_alone", "applied"),
    }


@pytest.mark.parametrize("address", ["random_id.imported", "random_id.kept_outside", "random_id.new_name"])
def test_a_change_that_needs_no_operation_is_unknown_because_only_the_state_shows_it_done(address: str) -> None:
    """An import, a forget and a rename run no operation, so the log cannot show they were done."""
    change = _change_of(_without_state("change"), address)
    assert (change.outcome_from, change.completed, change.outcome) == ("none", [], STATE_NOT_READ)


def test_a_create_whose_completion_was_cut_is_unknown_because_the_state_was_not_read(tmp_path: Path) -> None:
    """Line 6 said the create completed. Only the state would show that it did."""
    log = _log_with(tmp_path, "errored", cut=(6,))
    assert detail(log).damaged_lines == 1
    change = _change_of(_without_state("errored", log), "terraform_data.independent")
    assert (change.outcome_from, change.completed, change.outcome) == ("none", STATE_NOT_READ, STATE_NOT_READ)


def test_a_change_the_log_never_names_is_unknown_because_the_state_was_not_read(tmp_path: Path) -> None:
    change = _change_of(
        _without_state("errored", _log_with(tmp_path, "errored", cut=(4,))), "terraform_data.after_unwritable"
    )
    assert (change.outcome_from, change.outcome) == ("none", STATE_NOT_READ)


def test_a_change_the_log_saw_planned_and_not_started_is_unknown_when_the_log_lost_messages(tmp_path: Path) -> None:
    """Its start may be among the lost lines, and only the state would show whether it ran."""
    change = _change_of(
        _without_state("errored", _log_with(tmp_path, "errored", cut=(6,))), "terraform_data.after_unwritable"
    )
    assert (change.outcome_from, change.outcome) == ("none", STATE_NOT_READ)


def test_what_the_log_saw_end_is_kept_whatever_else_was_lost(tmp_path: Path) -> None:
    change = _change_of(_without_state("errored", _log_with(tmp_path, "errored", cut=(6,))), "local_file.unwritable")
    assert (change.outcome_from, change.outcome) == ("apply_log_alone", "errored")


def test_an_update_whose_end_the_log_lost_is_unknown_because_of_the_log(tmp_path: Path) -> None:
    """The state never settles an update, so its marker says the log lost it.

    The summary is cut too: a summary that survives shows every change was made.
    """
    lines = (APPLY / "change.apply.ndjson").read_text(encoding="utf-8").splitlines()
    end = next(
        number
        for number, line in enumerate(lines, 1)
        if '"type":"apply_complete"' in line and '"addr":"terraform_data.config"' in line
    )
    summary = next(number for number, line in enumerate(lines, 1) if '"type":"change_summary"' in line)
    change = _change_of(
        _without_state("change", _log_with(tmp_path, "change", cut=(end, summary))), "terraform_data.config"
    )
    assert (change.action, change.outcome_from, change.completed, change.outcome) == (
        "update",
        "none",
        UNSETTLED,
        UNSETTLED,
    )


@pytest.mark.parametrize("name", ["deposed-cleared", "deposed-lone"])
def test_every_deposed_object_s_delete_is_unknown_because_the_state_was_not_read(name: str) -> None:
    deposed = _without_state(name).apply.tool_data.deposed
    assert deposed and {entry.outcome for entry in deposed} == {STATE_NOT_READ}


def test_a_whole_log_whose_every_delete_completed_completes_the_current_object_s_delete() -> None:
    change = _change_of(_without_state("deposed-cleared"), "terraform_data.server")
    assert (change.action, change.outcome_from, change.outcome) == ("replace", "apply_log_alone", "applied")


def _deposed_cleared_with(tmp_path: Path, *, failed: tuple[int, ...] = (), cut: tuple[int, ...] = ()) -> ApplyReading:
    """The real deposed-cleared log, with the delete ends on lines ``failed`` failed instead of completed.

    Lines ``cut`` are cut after Terraform's mark, as damaged lines. A log with a failed delete has no summary, since
    Terraform writes its counts only when every change was made.
    """
    lines = (APPLY / "deposed-cleared.apply.ndjson").read_text(encoding="utf-8").splitlines()
    kept: list[str] = []
    for number, line in enumerate(lines, 1):
        message: dict[str, Any] = json.loads(line)
        if failed and message.get("type") == "change_summary":
            continue
        if number in failed:
            message["type"] = "apply_errored"
        kept.append(line[: line.index(_MARK) + len(_MARK)] if number in cut else json.dumps(message))
    path = tmp_path / "apply.ndjson"
    path.write_text("".join(line + "\n" for line in kept), encoding="utf-8")
    return load_apply_log(path)


# The two delete ends of the deposed-cleared log: one for the deposed object, one for the current object.
DELETE_ENDS = (11, 12)
SUMMARY = 13


def test_a_whole_log_with_failed_and_completed_deletes_leaves_the_current_object_s_delete_unknown(
    tmp_path: Path,
) -> None:
    """Only the state would show which delete was the current object's, so its replace stays unknown."""
    reading = _without_state("deposed-cleared", _deposed_cleared_with(tmp_path, failed=DELETE_ENDS[1:]))
    change = _change_of(reading, "terraform_data.server")
    assert (change.outcome_from, change.completed, change.outcome) == ("none", STATE_NOT_READ, STATE_NOT_READ)


def test_a_whole_log_whose_every_delete_failed_fails_the_current_object_s_delete(tmp_path: Path) -> None:
    reading = _without_state("deposed-cleared", _deposed_cleared_with(tmp_path, failed=DELETE_ENDS))
    change = _change_of(reading, "terraform_data.server")
    assert (change.outcome_from, change.completed, change.outcome) == ("apply_log_alone", ["create"], "errored")


def test_a_log_that_lost_a_delete_end_beside_deposed_objects_leaves_the_current_object_s_delete_unknown(
    tmp_path: Path,
) -> None:
    log = _deposed_cleared_with(tmp_path, cut=(DELETE_ENDS[1], SUMMARY))
    change = _change_of(_without_state("deposed-cleared", log), "terraform_data.server")
    assert (change.outcome_from, change.completed, change.outcome) == ("none", STATE_NOT_READ, STATE_NOT_READ)


def test_a_replace_whose_create_lines_were_lost_is_unknown_and_not_failed(tmp_path: Path) -> None:
    """The log saw the delete complete and no failure. The create's lines may be among the lost ones."""
    log = _log_with(tmp_path, "change", cut=(18,), lost=(19, 20))
    change = _change_of(_without_state("change", log), "random_password.db")
    assert (change.action, change.outcome_from, change.outcome) == ("replace", "none", STATE_NOT_READ)


def test_a_log_and_a_plan_of_two_terraform_versions_are_refused_without_the_state() -> None:
    log = dataclasses.replace(apply_reading("create"), tool_version="1.13.0")
    with pytest.raises(InvalidInputError, match="The applied plan and the apply log were not written by one Terraform"):
        tool_run_deployment(plan_reading("create"), log, None)
