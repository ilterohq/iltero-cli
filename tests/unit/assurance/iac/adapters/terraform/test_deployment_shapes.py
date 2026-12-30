"""What a Terraform deployment did, for shapes no real capture holds yet and for a log that lost messages."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest

from iltero.assurance.iac.adapters.terraform.apply import load_apply_log
from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.adapters.terraform.state import TerraformStateDetail, load_state
from iltero.assurance.iac.readings import ApplyReading, DeploymentReading
from iltero.assurance.iac.settled import UNSETTLED
from iltero.core.exceptions import InvalidInputError
from tests.plan_digests import tool_run_deployment
from tests.unit.assurance.iac.adapters.conftest import APPLY, apply_reading, detail, plan_reading, state_reading

AWS = "registry.terraform.io/hashicorp/aws"
BUCKET_ARN = ":".join(("arn", "aws", "s3", "", "", "logs-bucket"))
OTHER_ARN = ":".join(("arn", "aws", "s3", "", "", "other-bucket"))
AT = "2026-09-22T21:46:43.342446-04:00"


# --- shapes no real capture holds yet -------------------------------------------------------------


def _ui(message: dict[str, Any]) -> dict[str, Any]:
    """A message as Terraform writes it for the person running it."""
    return {"@level": "info", "@module": "terraform.ui", **message}


def _write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


# One of Terraform's messages cut short, as the last line of a log: it still carries Terraform's mark.
CUT_TAIL = '{"@level":"info","@message":"aws_s3_bucket.b: Destruction complete","@module":"terraform.ui","@ti\n'
# The error Terraform ends a log with when it stops before every change was made.
STOPPED = {"type": "diagnostic", "diagnostic": {"severity": "error", "summary": "execution halted"}}


def _triple(
    tmp_path: Path,
    change: dict[str, Any],
    log_lines: list[dict[str, Any]],
    state_resources: list[dict[str, Any]],
    trailing: str = "",
) -> DeploymentReading:
    plan = {
        "format_version": "1.2",
        "terraform_version": "1.14.0",
        "planned_values": {"root_module": {}},
        "configuration": {"root_module": {}},
        "resource_changes": [change],
    }
    version = {"type": "version", "terraform": "1.14.0", "ui": "1.2"}
    state = {
        "format_version": "1.0",
        "terraform_version": "1.14.0",
        "values": {"root_module": {"resources": state_resources}},
    }
    return tool_run_deployment(
        load_plan(_write(tmp_path, "plan.json", json.dumps(plan))),
        load_apply_log(
            _write(
                tmp_path, "apply.ndjson", "".join(json.dumps(_ui(m)) + "\n" for m in [version, *log_lines]) + trailing
            )
        ),
        load_state(_write(tmp_path, "state.json", json.dumps(state))),
    )


def _bucket_change(actions: list[str], before: dict[str, Any] | None = None, **change: Any) -> dict[str, Any]:
    return {
        "address": "aws_s3_bucket.b",
        "mode": "managed",
        "type": "aws_s3_bucket",
        "name": "b",
        "provider_name": AWS,
        "change": {
            "actions": actions,
            "before": {"arn": BUCKET_ARN} if before is None else before,
            "after": {},
            "after_unknown": {},
            "after_sensitive": {},
            "before_sensitive": {},
            **change,
        },
    }


def _planned(action: str) -> dict[str, Any]:
    return {"type": "planned_change", "change": {"resource": {"addr": "aws_s3_bucket.b"}, "action": action}}


def _hook(kind: str, action: str) -> dict[str, Any]:
    return {"@timestamp": AT, "type": kind, "hook": {"resource": {"addr": "aws_s3_bucket.b"}, "action": action}}


def _bucket_in_state(arn: str = BUCKET_ARN) -> dict[str, Any]:
    return {
        "address": "aws_s3_bucket.b",
        "mode": "managed",
        "type": "aws_s3_bucket",
        "name": "b",
        "provider_name": AWS,
        "values": {"arn": arn},
        "sensitive_values": {},
    }


def test_a_plan_whose_values_before_the_apply_are_not_an_object_is_refused(tmp_path: Path) -> None:
    change = _bucket_change(["update"])
    change["change"]["before"] = ["not", "an", "object"]
    ran = [_planned("update"), _hook("apply_start", "update"), _hook("apply_complete", "update")]
    with pytest.raises(InvalidInputError, match="aws_s3_bucket.b: the applied plan's values before the apply"):
        _triple(tmp_path, change, ran, [_bucket_in_state()])


def test_an_updated_resource_that_is_another_cloud_resource_in_the_state_is_refused(tmp_path: Path) -> None:
    ran = [_planned("update"), _hook("apply_start", "update"), _hook("apply_complete", "update")]
    assert (
        _triple(tmp_path, _bucket_change(["update"]), ran, [_bucket_in_state()]).apply.changes[0].outcome == "applied"
    )
    with pytest.raises(InvalidInputError, match="names a different cloud resource from the one in the plan"):
        _triple(tmp_path, _bucket_change(["update"]), ran, [_bucket_in_state(OTHER_ARN)])


def test_a_replacement_is_a_new_object_and_may_be_another_cloud_resource(tmp_path: Path) -> None:
    ran = [
        _planned("replace"),
        _hook("apply_start", "delete"),
        _hook("apply_complete", "delete"),
        _hook("apply_start", "create"),
        _hook("apply_complete", "create"),
    ]
    reading = _triple(tmp_path, _bucket_change(["delete", "create"]), ran, [_bucket_in_state(OTHER_ARN)])
    assert reading.apply.changes[0].outcome == "applied"


def test_a_replacement_that_never_ran_still_holds_its_old_object(tmp_path: Path) -> None:
    with pytest.raises(InvalidInputError, match="names a different cloud resource from the one in the plan"):
        _triple(
            tmp_path,
            _bucket_change(["delete", "create"]),
            [_planned("replace"), STOPPED],
            [_bucket_in_state(OTHER_ARN)],
        )


def test_a_replacement_that_forgets_its_old_object_and_never_ran_is_read_as_not_attempted(tmp_path: Path) -> None:
    reading = _triple(
        tmp_path, _bucket_change(["create", "forget"]), [_planned("replace"), STOPPED], [_bucket_in_state()]
    )
    (change,) = reading.apply.changes
    assert (change.required, change.outcome, reading.departures) == (["create"], "not_attempted", ())


def test_an_import_with_an_update_that_never_ran_is_read_as_not_attempted(tmp_path: Path) -> None:
    importing = _bucket_change(["update"], importing={"id": "logs-bucket"})
    reading = _triple(tmp_path, importing, [_planned("update"), STOPPED], [])
    (change,) = reading.apply.changes
    assert (change.imported, change.outcome) == (True, "not_attempted")


def test_a_log_with_neither_its_counts_nor_an_error_was_cut_and_lost_its_end(tmp_path: Path) -> None:
    """Without Terraform's error, a change the log never saw start may have run, so it is never not attempted."""
    importing = _bucket_change(["update"], importing={"id": "logs-bucket"})
    reading = _triple(tmp_path, importing, [_planned("update")], [])
    data = reading.apply.tool_data
    assert data.summary == UNSETTLED and data.errors_reported == 0 and data.lost_messages
    (change,) = reading.apply.changes
    assert (change.outcome_from, change.outcome) == ("none", UNSETTLED)


def test_a_damaged_log_that_ends_with_an_error_reports_no_counts(tmp_path: Path) -> None:
    importing = _bucket_change(["update"], importing={"id": "logs-bucket"})
    data = _triple(tmp_path, importing, [_planned("update"), STOPPED], [], CUT_TAIL).apply.tool_data
    assert data.summary is None and data.errors_reported == 1 and data.lost_messages


def test_a_damaged_log_with_neither_its_counts_nor_an_error_lost_its_end(tmp_path: Path) -> None:
    importing = _bucket_change(["update"], importing={"id": "logs-bucket"})
    data = _triple(tmp_path, importing, [_planned("update")], [], CUT_TAIL).apply.tool_data
    assert data.summary == UNSETTLED and data.errors_reported == 0


def test_a_real_apply_stopped_by_an_interrupt_did_not_attempt_what_came_after(tmp_path: Path) -> None:
    """Terraform 1.14.0 stopped by SIGINT ends its log with its errors, so the log shows what it never started."""
    reading = tool_run_deployment(
        plan_reading("interrupted"), apply_reading("interrupted"), state_reading("interrupted")
    )
    outcomes = {change.address: change.outcome for change in reading.apply.changes}
    assert outcomes == {
        "terraform_data.after": "not_attempted",
        "terraform_data.fast": "applied",
        "terraform_data.slow": "errored",
    }
    assert reading.apply.tool_data.summary is None and not reading.apply.tool_data.lost_messages


def test_a_real_apply_that_was_killed_leaves_what_came_after_unknown(tmp_path: Path) -> None:
    """Terraform 1.14.0 killed by SIGKILL writes neither its counts nor an error, so its log lost its end."""
    reading = tool_run_deployment(plan_reading("killed"), apply_reading("killed"), state_reading("killed"))
    after = _change_of(reading, "terraform_data.after")
    assert (after.outcome_from, after.outcome) == ("state", UNSETTLED)
    assert reading.apply.tool_data.summary == UNSETTLED and reading.apply.tool_data.lost_messages


def test_a_replacement_whose_delete_ran_and_whose_create_failed_left_the_state(tmp_path: Path) -> None:
    ran = [
        _planned("replace"),
        _hook("apply_start", "delete"),
        _hook("apply_complete", "delete"),
        _hook("apply_start", "create"),
        _hook("apply_errored", "create"),
    ]
    reading = _triple(tmp_path, _bucket_change(["delete", "create"]), ran, [])
    (change,) = reading.apply.changes
    assert (change.outcome, change.completed) == ("errored", ["delete"])
    assert [(d.address, d.removal) for d in reading.departures] == [("aws_s3_bucket.b", "deleted")]


# --- a log that lost messages: the state settles what it can -----------------------------------------------

# Where Terraform's module mark ends on each line of the real errored log, so a cut can keep or lose it.
_MARK = '"@module":"terraform.ui"'


def _errored_log_with(tmp_path: Path, *, cut: tuple[int, ...] = (), lost: tuple[int, ...] = ()) -> ApplyReading:
    """The real errored log with lines cut just after Terraform's mark, or lost with nothing left."""
    lines = (APPLY / "errored.apply.ndjson").read_text(encoding="utf-8").splitlines(keepends=True)
    kept = [
        line[: line.index(_MARK) + len(_MARK)] + "\n" if number in cut else line
        for number, line in enumerate(lines, 1)
        if number not in lost
    ]
    return load_apply_log(_write(tmp_path, "apply.ndjson", "".join(kept)))


def _change_of(reading: DeploymentReading, address: str) -> Any:
    return next(change for change in reading.apply.changes if change.address == address)


def test_a_create_whose_completion_was_cut_is_settled_by_the_state(tmp_path: Path) -> None:
    """Line 6 said the create completed; the object is in the state, and not tainted."""
    log = _errored_log_with(tmp_path, cut=(6,))
    assert (detail(log).damaged_lines, detail(log).noise_lines) == (1, 0)
    reading = tool_run_deployment(plan_reading("errored"), log, state_reading("errored"))
    change = _change_of(reading, "terraform_data.independent")
    assert (change.outcome_from, change.completed, change.outcome) == ("state", ["create"], "applied")
    assert reading.apply.tool_data.log_lines.interrupted_operations == 1
    assert reading.apply.outcomes_from == "apply_log_and_state"
    # The log still ends with Terraform's error, so it reports its stop and holds no counts.
    assert reading.apply.tool_data.summary is None and reading.apply.tool_data.errors_reported > 0


def test_a_job_stopped_mid_apply_leaves_no_damaged_line_but_an_operation_that_never_ended(tmp_path: Path) -> None:
    """A stopped job cuts the log at a line break: the operation still running is what shows it."""
    log = _errored_log_with(tmp_path, lost=(6, 7, 8, 9))
    assert (detail(log).damaged_lines, detail(log).noise_lines) == (0, 0)
    reading = tool_run_deployment(plan_reading("errored"), log, state_reading("errored"))
    change = _change_of(reading, "terraform_data.independent")
    assert (change.outcome_from, change.outcome) == ("state", "applied")
    assert reading.apply.tool_data.log_lines.interrupted_operations == 1


def test_with_no_damaged_line_a_change_the_log_never_saw_start_is_unknown_when_an_operation_never_ended(
    tmp_path: Path,
) -> None:
    """The job stopped with an operation still running. A change the log planned and never saw start may have
    started on a message the log lost, so the state settles it, and nothing is recorded as not attempted."""
    log = _errored_log_with(tmp_path, lost=(6, 7, 8, 9))
    reading = tool_run_deployment(plan_reading("errored"), log, state_reading("errored"))
    change = _change_of(reading, "terraform_data.after_unwritable")
    assert (change.outcome_from, change.completed, change.outcome) == ("state", [], UNSETTLED)
    assert all(entry.outcome != "not_attempted" for entry in reading.apply.changes if entry.required)


def test_a_cut_line_without_terraforms_mark_is_noise_but_its_operation_still_never_ended(tmp_path: Path) -> None:
    lines = (APPLY / "errored.apply.ndjson").read_text(encoding="utf-8").splitlines(keepends=True)
    lines[5] = lines[5][:40] + "\n"  # cut before the module mark, not on the last line
    log = load_apply_log(_write(tmp_path, "apply.ndjson", "".join(lines)))
    assert (detail(log).damaged_lines, detail(log).noise_lines) == (0, 1)
    change = _change_of(
        tool_run_deployment(plan_reading("errored"), log, state_reading("errored")), "terraform_data.independent"
    )
    assert (change.outcome_from, change.outcome) == ("state", "applied")


def test_a_create_the_log_saw_start_whose_end_was_lost_and_that_left_nothing_errored(tmp_path: Path) -> None:
    reading = tool_run_deployment(
        plan_reading("errored"), _errored_log_with(tmp_path, lost=(8,)), state_reading("errored")
    )
    change = _change_of(reading, "local_file.unwritable")
    assert (change.outcome_from, change.completed, change.outcome) == ("state", [], "errored")


def test_a_create_whose_every_message_was_lost_and_that_left_nothing_is_unknown(tmp_path: Path) -> None:
    """Its planned change was cut: nothing tells a failure from an attempt never made."""
    reading = tool_run_deployment(
        plan_reading("errored"), _errored_log_with(tmp_path, cut=(4,)), state_reading("errored")
    )
    change = _change_of(reading, "terraform_data.after_unwritable")
    assert (change.outcome_from, change.completed, change.outcome) == ("state", [], UNSETTLED)


def test_an_error_about_a_change_that_never_started_is_kept_as_not_attempted(tmp_path: Path) -> None:
    """Terraform plans each change again as it applies; an error there names the change, and nothing ran."""
    reading = tool_run_deployment(
        plan_reading("errored"), _errored_log_with(tmp_path, lost=(7, 8)), state_reading("errored")
    )
    change = _change_of(reading, "local_file.unwritable")
    assert (change.outcome_from, change.completed, change.outcome) == ("apply_log", [], "not_attempted")


def test_what_the_log_saw_end_is_kept_whatever_else_was_lost(tmp_path: Path) -> None:
    reading = tool_run_deployment(
        plan_reading("errored"), _errored_log_with(tmp_path, cut=(6,)), state_reading("errored")
    )
    change = _change_of(reading, "local_file.unwritable")
    assert (change.outcome_from, change.outcome) == ("apply_log", "errored")


def test_a_surviving_summary_completes_what_the_log_saw_start(tmp_path: Path) -> None:
    """Terraform writes its counts only when every change was made: an end the log lost was a completion."""
    lines = (APPLY / "create.apply.ndjson").read_text(encoding="utf-8").splitlines(keepends=True)
    ends = [n for n, line in enumerate(lines, 1) if '"type":"apply_complete"' in line]
    lines[ends[0] - 1] = lines[ends[0] - 1][: lines[ends[0] - 1].index(_MARK) + len(_MARK)] + "\n"
    log = load_apply_log(_write(tmp_path, "apply.ndjson", "".join(lines)))
    reading = tool_run_deployment(plan_reading("create"), log, state_reading("create"))
    assert detail(log).damaged_lines == 1 and reading.apply.tool_data.summary is not None
    assert {change.outcome for change in reading.apply.changes} == {"applied"}
    assert reading.apply.outcomes_from == "apply_log"


def test_a_state_never_written_settles_nothing(tmp_path: Path) -> None:
    """An empty state naming no version was never written to: it may be another workspace's."""
    empty = dataclasses.replace(state_reading("errored"), tool_version=None, resources=())
    with pytest.raises(InvalidInputError, match="may belong to another workspace"):
        tool_run_deployment(plan_reading("errored"), _errored_log_with(tmp_path, cut=(6,)), empty)


def test_a_delete_whose_object_is_gone_was_deleted(tmp_path: Path) -> None:
    ran = [_planned("delete"), _hook("apply_start", "delete")]
    (change,) = _triple(tmp_path, _bucket_change(["delete"]), ran, [], CUT_TAIL).apply.changes
    assert (change.outcome_from, change.completed, change.outcome) == ("state", ["delete"], "applied")


def test_an_update_the_log_did_not_see_finish_is_unsettled(tmp_path: Path) -> None:
    ran = [_planned("update"), _hook("apply_start", "update")]
    (change,) = _triple(tmp_path, _bucket_change(["update"]), ran, [_bucket_in_state()], CUT_TAIL).apply.changes
    assert (change.outcome_from, change.completed, change.outcome) == ("none", UNSETTLED, UNSETTLED)


@pytest.mark.parametrize(
    ("state", "settled"),
    [([_bucket_in_state(OTHER_ARN)], (["create", "delete"], "applied")), ([], (["delete"], "errored"))],
    ids=["another cloud resource there now", "nothing there now"],
)
def test_a_replacement_the_state_settles(tmp_path: Path, state: list[dict[str, Any]], settled: tuple[Any, ...]) -> None:
    ran = [_planned("replace"), _hook("apply_start", "delete")]
    (change,) = _triple(tmp_path, _bucket_change(["delete", "create"]), ran, state, CUT_TAIL).apply.changes
    assert (change.outcome_from, change.completed, change.outcome) == ("state", *settled)


def test_a_replacement_whose_create_lines_were_lost_is_settled_by_the_state(tmp_path: Path) -> None:
    """The log saw the delete complete and no failure. The create's lines may be among the lost ones."""
    ran = [_planned("replace"), _hook("apply_start", "delete"), _hook("apply_complete", "delete")]
    state = [_bucket_in_state(OTHER_ARN)]
    (change,) = _triple(tmp_path, _bucket_change(["delete", "create"]), ran, state, CUT_TAIL).apply.changes
    assert (change.outcome_from, change.completed, change.outcome) == ("state", ["create", "delete"], "applied")


@pytest.mark.parametrize(
    ("actions", "settled"),
    [
        (["create"], ("state", [], UNSETTLED)),
        (["delete"], ("state", [], UNSETTLED)),
        (["update"], ("none", UNSETTLED, UNSETTLED)),
    ],
    ids=["create", "delete", "update"],
)
def test_a_change_the_log_never_saw_start_is_unknown_when_lines_were_damaged(
    tmp_path: Path, actions: list[str], settled: tuple[Any, ...]
) -> None:
    """A damaged line may have been the change's start, so the log cannot show that it was not attempted."""
    action = "replace" if len(actions) == 2 else actions[0]
    change = _bucket_change(actions, before={}) if actions == ["create"] else _bucket_change(actions)
    state = [] if actions == ["create"] else [_bucket_in_state()]
    (applied,) = _triple(tmp_path, change, [_planned(action)], state, CUT_TAIL).apply.changes
    assert (applied.outcome_from, applied.completed, applied.outcome) == settled


def test_a_replacement_the_log_never_saw_start_is_refused_when_lines_were_damaged_and_the_state_cannot_settle_it(
    tmp_path: Path,
) -> None:
    """The same cloud resource is there. A resource named by its name keeps its id when it is deleted and made again,
    so the state cannot show that nothing was removed."""
    change = _bucket_change(["delete", "create"])
    with pytest.raises(InvalidInputError, match="may have removed an object"):
        _triple(tmp_path, change, [_planned("replace")], [_bucket_in_state()], CUT_TAIL)


def test_a_replacement_partly_done_that_the_state_cannot_settle_keeps_the_log_s_word(tmp_path: Path) -> None:
    """The same cloud resource is there, so the state cannot say whether the create ran."""
    ran = [_planned("replace"), _hook("apply_start", "delete"), _hook("apply_complete", "delete")]
    state = [_bucket_in_state()]
    (change,) = _triple(tmp_path, _bucket_change(["delete", "create"]), ran, state, CUT_TAIL).apply.changes
    assert (change.outcome_from, change.completed, change.outcome) == ("apply_log", ["delete"], "errored")


def test_a_state_that_undoes_an_operation_the_log_saw_complete_is_refused(tmp_path: Path) -> None:
    """The log saw the new object created first. A state with no object at all is not of the same apply."""
    ran = [_planned("replace"), _hook("apply_start", "create"), _hook("apply_complete", "create")]
    with pytest.raises(InvalidInputError, match="contradicts an operation that the apply log saw complete"):
        _triple(tmp_path, _bucket_change(["create", "delete"]), ran, [], CUT_TAIL)


def test_a_replacement_the_state_cannot_settle_is_refused(tmp_path: Path) -> None:
    """The same cloud resource is there: replaced with an unchanged id, or never touched — what left is unknown."""
    ran = [_planned("replace"), _hook("apply_start", "delete")]
    with pytest.raises(InvalidInputError, match="the state does not show the outcome either"):
        _triple(tmp_path, _bucket_change(["delete", "create"]), ran, [_bucket_in_state()], CUT_TAIL)


def test_a_change_the_log_says_applied_but_the_state_marks_tainted_is_refused(tmp_path: Path) -> None:
    ran = [_planned("update"), _hook("apply_start", "update"), _hook("apply_complete", "update")]
    tainted = {**_bucket_in_state(), "tainted": True}
    with pytest.raises(InvalidInputError, match="marks as tainted a change that the apply log says was applied"):
        _triple(tmp_path, _bucket_change(["update"]), ran, [tainted])


def test_a_delete_whose_every_message_was_lost_and_whose_object_is_there_is_unknown(tmp_path: Path) -> None:
    (change,) = _triple(tmp_path, _bucket_change(["delete"]), [], [_bucket_in_state()], CUT_TAIL).apply.changes
    assert (change.outcome_from, change.completed, change.outcome) == ("state", [], UNSETTLED)


def test_a_create_whose_end_was_lost_and_whose_object_is_tainted_errored(tmp_path: Path) -> None:
    ran = [_planned("create"), _hook("apply_start", "create")]
    tainted = {**_bucket_in_state(), "tainted": True}
    creating = _bucket_change(["create"], before={})
    (change,) = _triple(tmp_path, creating, ran, [tainted], CUT_TAIL).apply.changes
    assert (change.outcome_from, change.completed, change.outcome) == ("state", [], "errored")


@pytest.mark.parametrize(
    ("actions", "state", "settled"),
    [
        (
            ["create", "delete"],
            [_bucket_in_state(OTHER_ARN), {**_bucket_in_state(), "deposed_key": "00000001"}],
            (["create"], "errored"),
        ),
        (["delete", "create"], [{**_bucket_in_state(OTHER_ARN), "tainted": True}], (["delete"], "errored")),
    ],
    ids=["the old copy set aside was never deleted", "the old one deleted first, the new one tainted"],
)
def test_a_replacement_the_state_settles_by_what_it_set_aside(
    tmp_path: Path, actions: list[str], state: list[dict[str, Any]], settled: tuple[Any, ...]
) -> None:
    ran = [_planned("replace"), _hook("apply_start", "create")]
    (change,) = _triple(tmp_path, _bucket_change(actions), ran, state, CUT_TAIL).apply.changes
    assert (change.outcome_from, *settled) == ("state", change.completed, change.outcome)


def test_a_real_replacement_whose_new_object_failed_is_read_as_errored_with_the_old_one_set_aside() -> None:
    """Real Terraform: the new object's setup step failed, so it is tainted, and the old one is kept, deposed."""
    reading = tool_run_deployment(
        plan_reading("deposed-left"), apply_reading("deposed-left"), state_reading("deposed-left")
    )
    (change,) = reading.apply.changes
    assert (change.action, change.completed, change.outcome, change.outcome_from) == (
        "replace",
        [],
        "errored",
        "apply_log",
    )
    assert state_reading("deposed-left").detail == TerraformStateDetail(
        tainted=frozenset({"terraform_data.server"}), deposed_keys=frozenset({("terraform_data.server", "bb9fd791")})
    )
