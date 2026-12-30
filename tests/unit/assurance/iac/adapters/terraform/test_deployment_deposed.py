"""Deposed objects: old copies a replacement set aside, and how the state after the apply settles their deletes.

The two real applies are read as captured. Every other case copies one of
them in memory, changes the copy and writes it to a temporary folder. The
fixture files themselves are never changed.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.iac.tools.terraform import TerraformApplySummary

from iltero.assurance.iac.adapters.terraform.apply import load_apply_log
from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.adapters.terraform.state import load_state
from iltero.assurance.iac.readings import DeploymentReading
from iltero.assurance.iac.settled import UNSETTLED
from iltero.core.exceptions import InvalidInputError
from tests.plan_digests import tool_run_deployment
from tests.unit.assurance.iac.adapters.conftest import APPLY, apply_reading

ADDRESS = "terraform_data.server"
KEY = "bb9fd791"
# The ids of the objects in the real deposed-cleared apply, as its plan and log name them.
DEPOSED_ID = "57c3df4b-830e-540b-da42-b68dc284ca4f"
CURRENT_ID = "a2f1cb23-6ffe-fcc7-f7bb-e3d991c6a655"
NEW_ID = "5c5ce482-a125-773b-23cb-c342609e6ee8"
# A second deposed object, added in memory to the real plan.
OTHER_KEY = "cc0a1b2d"
OTHER_ID = "11111111-2222-3333-4444-5555aaaa5555"
# The deposed object the real deposed-lone apply deletes alone, its resource's current object unchanged.
LONE_KEY = "49d4dc32"
LONE_ID = "12d8cc44-c595-5fc4-bd2f-38efb0205676"
# A line of Terraform's cut short, as a stopped job leaves it.
CUT_TAIL = '{"@level":"info","@message":"terraform_data.server: Destroying...","@module":"terraform.ui","@ti\n'


class Apply:
    """One of the real applies, parsed, for a test to change before it is read."""

    def __init__(self, name: str) -> None:
        self.plan: dict[str, Any] = json.loads((APPLY / f"{name}.plan.json").read_bytes())
        raw = (APPLY / f"{name}.apply.ndjson").read_text(encoding="utf-8").splitlines()
        self.log: list[dict[str, Any]] = [json.loads(line) for line in raw if line.strip()]
        self.state: dict[str, Any] = json.loads((APPLY / f"{name}.state.json").read_bytes())
        self.trailing = ""

    def read(self, folder: Path) -> DeploymentReading:
        (folder / "plan.json").write_text(json.dumps(self.plan), encoding="utf-8")
        lines = "".join(json.dumps(message) + "\n" for message in self.log)
        (folder / "apply.ndjson").write_text(lines + self.trailing, encoding="utf-8")
        (folder / "state.json").write_text(json.dumps(self.state), encoding="utf-8")
        return tool_run_deployment(
            load_plan(folder / "plan.json"), load_apply_log(folder / "apply.ndjson"), load_state(folder / "state.json")
        )

    def hooks(self, kind: str, action: str) -> list[dict[str, Any]]:
        return [m for m in self.log if m["type"] == kind and m["hook"].get("action") == action]

    def delete_start(self, object_id: str) -> dict[str, Any]:
        (start,) = [m for m in self.hooks("apply_start", "delete") if m["hook"]["id_value"] == object_id]
        return start

    def drop(self, *messages: dict[str, Any]) -> None:
        self.log = [m for m in self.log if not any(m is dropped for dropped in messages)]

    def stop_with_an_error(self) -> None:
        """Terraform stopped before every change was made: its log ends with an error, not with its counts."""
        self.drop_summary()
        self.log.append(
            {
                "@level": "error",
                "@module": "terraform.ui",
                "type": "diagnostic",
                "diagnostic": {"severity": "error", "summary": "execution halted"},
            }
        )

    def drop_summary(self) -> None:
        """Terraform writes its counts only when every change was made."""
        self.log = [m for m in self.log if m["type"] != "change_summary"]

    def resources(self, document: dict[str, Any]) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = document["values"]["root_module"]["resources"]
        return found

    def keep_deposed(self, key: str = KEY, object_id: str = DEPOSED_ID) -> None:
        """The state after the apply still holds the deposed object."""
        (current,) = [r for r in self.resources(self.state) if "deposed_key" not in r]
        old = copy.deepcopy(current)
        old["values"]["id"] = object_id
        self.resources(self.state).append({**old, "deposed_key": key})

    def deposed_change(self) -> dict[str, Any]:
        (entry,) = [c for c in self.plan["resource_changes"] if c.get("deposed") == KEY]
        return entry

    def current_change(self) -> dict[str, Any]:
        (entry,) = [c for c in self.plan["resource_changes"] if c.get("deposed") is None]
        return entry


def _changes(reading: DeploymentReading) -> list[tuple[Any, ...]]:
    return [(change.action, change.outcome_from, change.completed, change.outcome) for change in reading.apply.changes]


def _deposed(reading: DeploymentReading) -> dict[str, Any]:
    """Each deposed object's delete, by its key, with its outcome. Terraform's part of the apply lists them."""
    return {entry.key: entry.outcome for entry in reading.apply.tool_data.deposed}


def _destroyed(reading: DeploymentReading) -> int:
    return reading.apply.tool_data.destroyed


# --- the two real applies --------------------------------------------------------------------------


def test_a_real_apply_that_replaces_the_object_and_deletes_its_deposed_copy_reads_both(tmp_path: Path) -> None:
    reading = Apply("deposed-cleared").read(tmp_path)
    assert _changes(reading) == [("replace", "apply_log", ["create", "delete"], "applied")]
    assert _deposed(reading) == {KEY: "applied"}
    summary = reading.apply.tool_data.summary
    assert isinstance(summary, TerraformApplySummary) and summary.model_dump() == {
        "added": 1,
        "changed": 0,
        "imported": 0,
        "removed": 1,
    }
    assert reading.apply.outcomes_from == "apply_log"
    assert _destroyed(reading) == 1
    assert [(d.address, d.removal) for d in reading.departures] == [(ADDRESS, "deleted")]


def test_a_real_apply_that_deletes_a_deposed_object_alone_reads_it_and_accepts_terraforms_count(
    tmp_path: Path,
) -> None:
    """Terraform counts by address: a deposed delete alone at its address is in its removed count."""
    reading = Apply("deposed-lone").read(tmp_path)
    assert _changes(reading) == [] and _deposed(reading) == {LONE_KEY: "applied"}
    summary = reading.apply.tool_data.summary
    assert isinstance(summary, TerraformApplySummary) and summary.removed == 1
    assert _destroyed(reading) == 1 and reading.departures == ()


def test_a_real_replacement_that_failed_sets_the_old_object_aside_and_destroys_none(tmp_path: Path) -> None:
    reading = Apply("deposed-left").read(tmp_path)
    assert _changes(reading) == [("replace", "apply_log", [], "errored")]
    assert _destroyed(reading) == 0 and reading.departures == ()


def test_no_object_id_reaches_what_is_written(tmp_path: Path) -> None:
    reading = Apply("deposed-cleared").read(tmp_path)
    log = apply_reading("deposed-cleared")
    written = json.dumps([reading.apply.model_dump(mode="json"), log.as_dict()]) + repr(log.changes)
    assert not any(object_id in written for object_id in (DEPOSED_ID, CURRENT_ID, NEW_ID))
    (change,) = log.as_dict()["changes"]
    assert change["deletes"] == {"planned": 1, "started": 2, "completed": 2, "failed": 0}


# --- the state settles each deposed object ---------------------------------------------------------


def test_a_deposed_object_whose_delete_started_and_is_still_there_failed(tmp_path: Path) -> None:
    apply = Apply("deposed-cleared")
    apply.keep_deposed()
    apply.hooks("apply_complete", "delete")[0]["type"] = "apply_errored"
    apply.drop_summary()
    reading = apply.read(tmp_path)
    assert _deposed(reading) == {KEY: "errored"} and _destroyed(reading) == 0
    assert _changes(reading) == [("replace", "apply_log", ["create", "delete"], "applied")]


def test_a_deposed_object_whose_delete_never_started_was_not_attempted(tmp_path: Path) -> None:
    apply = Apply("deposed-cleared")
    apply.keep_deposed()
    apply.drop(apply.delete_start(DEPOSED_ID), apply.hooks("apply_complete", "delete")[0])
    apply.stop_with_an_error()
    reading = apply.read(tmp_path)
    assert _deposed(reading) == {KEY: "not_attempted"} and _destroyed(reading) == 0


def test_two_deposed_objects_at_one_address_are_settled_one_by_one(tmp_path: Path) -> None:
    """One is deleted and gone; the other's delete failed and the state still holds it."""
    apply = Apply("deposed-cleared")
    other = copy.deepcopy(apply.deposed_change())
    other["deposed"], other["change"]["before"]["id"] = OTHER_KEY, OTHER_ID
    apply.plan["resource_changes"].append(other)
    (planned,) = [m for m in apply.log if m["type"] == "planned_change" and m["change"]["action"] == "delete"]
    start = copy.deepcopy(apply.delete_start(DEPOSED_ID))
    start["hook"]["id_value"] = OTHER_ID
    failed = {**copy.deepcopy(apply.hooks("apply_complete", "delete")[0]), "type": "apply_errored"}
    apply.log[1:1] = [copy.deepcopy(planned)]
    apply.log[-2:-2] = [start, failed]
    apply.keep_deposed(OTHER_KEY, OTHER_ID)
    apply.drop_summary()
    reading = apply.read(tmp_path)
    assert _deposed(reading) == {KEY: "applied", OTHER_KEY: "errored"}
    assert _destroyed(reading) == 1
    assert [entry.key for entry in reading.apply.tool_data.deposed] == [KEY, OTHER_KEY]


def test_a_deposed_object_gone_with_its_delete_end_among_the_lost_lines_was_deleted(tmp_path: Path) -> None:
    apply = Apply("deposed-lone")
    apply.drop(*apply.hooks("apply_complete", "delete"))
    apply.drop_summary()
    apply.trailing = CUT_TAIL
    reading = apply.read(tmp_path)
    assert reading.apply.tool_data.log_lines.damaged_messages == 1
    assert _deposed(reading) == {LONE_KEY: "applied"} and _destroyed(reading) == 1


def test_a_deposed_object_still_there_with_lines_lost_and_no_start_seen_is_unknown(tmp_path: Path) -> None:
    """A failed delete and one that never started look the same when the start may be among the lost lines."""
    apply = Apply("deposed-lone")
    apply.drop(*apply.hooks("apply_start", "delete"), *apply.hooks("apply_complete", "delete"))
    apply.drop_summary()
    apply.keep_deposed(LONE_KEY, LONE_ID)
    apply.trailing = CUT_TAIL
    reading = apply.read(tmp_path)
    assert reading.apply.changes == [] and _deposed(reading) == {LONE_KEY: UNSETTLED}
    assert reading.apply.outcomes_from == "apply_log_and_state" and _destroyed(reading) == 0


def test_with_lines_lost_the_state_settles_the_current_objects_delete_too(tmp_path: Path) -> None:
    """The log's delete ends cannot be shared out, so the replaced object is left to the state.

    Here that state cannot settle it: the resource has no cloud identity to
    tell the new object from the old one, so the files are refused.
    """
    apply = Apply("deposed-cleared")
    apply.trailing = CUT_TAIL
    with pytest.raises(InvalidInputError, match="the state does not show the outcome either"):
        apply.read(tmp_path)


def _no_start_for_the_deposed_object(apply: Apply) -> None:
    apply.drop(apply.delete_start(DEPOSED_ID), apply.hooks("apply_complete", "delete")[0])


def _start_names_nothing(apply: Apply) -> None:
    apply.delete_start(DEPOSED_ID)["hook"]["id_value"] = OTHER_ID


def _no_id_in_the_plan(apply: Apply) -> None:
    del apply.deposed_change()["change"]["before"]["id"]


def _one_id_for_two_objects(apply: Apply) -> None:
    apply.deposed_change()["change"]["before"]["id"] = CURRENT_ID


def _ends_the_state_contradicts(apply: Apply) -> None:
    apply.keep_deposed()


def _an_unplanned_deposed_object(apply: Apply) -> None:
    apply.keep_deposed(OTHER_KEY, OTHER_ID)


def _a_deposed_object_updated(apply: Apply) -> None:
    apply.deposed_change()["change"]["actions"] = ["update"]


def _a_key_terraform_does_not_write(apply: Apply) -> None:
    apply.deposed_change()["deposed"] = "BB9FD791"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (_no_start_for_the_deposed_object, f"The deposed object {KEY} is gone, but the apply log never started"),
        (_start_names_nothing, "The apply log deletes an object that the applied plan does not name"),
        (_no_id_in_the_plan, "An object of the applied plan has no id to match against the apply log"),
        (_one_id_for_two_objects, "Two objects share one id, so the CLI cannot match the apply log"),
        (_ends_the_state_contradicts, "The apply log's delete ends do not agree with the state"),
        (_an_unplanned_deposed_object, "The state holds a deposed object that the applied plan does not name"),
        (_a_deposed_object_updated, "changes a deposed object in a way other than deleting it"),
        (_a_key_terraform_does_not_write, "names a deposed key that Terraform does not write"),
    ],
    ids=[
        "gone and never started",
        "a start that matches no object",
        "an object with no id",
        "two objects with one id",
        "ends the state contradicts",
        "an unplanned deposed object",
        "a deposed object updated",
        "a key Terraform does not write",
    ],
)
def test_a_deposed_delete_the_files_do_not_agree_on_is_refused(
    tmp_path: Path, change: Callable[[Apply], None], message: str
) -> None:
    apply = Apply("deposed-cleared")
    change(apply)
    with pytest.raises(InvalidInputError, match=message):
        apply.read(tmp_path)


def test_a_log_that_plans_a_deposed_delete_the_plan_does_not_name_is_refused(tmp_path: Path) -> None:
    apply = Apply("deposed-cleared")
    apply.plan["resource_changes"].remove(apply.deposed_change())
    with pytest.raises(InvalidInputError, match="The apply log deletes an object that the applied plan does not name"):
        apply.read(tmp_path)


def test_a_replacement_that_deletes_first_never_sets_an_old_object_aside(tmp_path: Path) -> None:
    apply = Apply("deposed-left")
    apply.current_change()["change"]["actions"] = ["delete", "create"]
    with pytest.raises(InvalidInputError, match="The state holds a deposed object that the applied plan does not name"):
        apply.read(tmp_path)


def test_a_failed_replacement_sets_aside_one_old_object_and_no_more(tmp_path: Path) -> None:
    """A deposed object the plan does not name is only ever the old object of a replacement that failed."""
    apply = Apply("deposed-left")
    apply.keep_deposed(OTHER_KEY, OTHER_ID)
    with pytest.raises(InvalidInputError, match="The state holds a deposed object that the applied plan does not name"):
        apply.read(tmp_path)


# --- the log at an address with several objects ----------------------------------------------------


def _start_without_id(apply: Apply) -> None:
    hook = apply.delete_start(DEPOSED_ID)["hook"]
    del hook["id_key"], hook["id_value"]


def _one_object_started_twice(apply: Apply) -> None:
    start = apply.delete_start(DEPOSED_ID)
    apply.log.insert(apply.log.index(start), copy.deepcopy(start))


def _more_ends_than_starts(apply: Apply) -> None:
    end = apply.hooks("apply_complete", "delete")[0]
    apply.log.insert(apply.log.index(end), copy.deepcopy(end))


def _a_second_end_before_the_second_start(apply: Apply) -> None:
    """The second delete starts at .479689; an end between the two starts can only be the first one's."""
    first, second = apply.hooks("apply_complete", "delete")
    first["@timestamp"] = second["@timestamp"] = "2026-09-23T20:42:49.479680-04:00"


def _a_second_change_that_is_not_a_delete(apply: Apply) -> None:
    (planned,) = [m for m in apply.log if m["type"] == "planned_change" and m["change"]["action"] == "delete"]
    planned["change"]["action"] = "update"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (_start_without_id, "This delete start names no object"),
        (_one_object_started_twice, "This operation started twice"),
        (_more_ends_than_starts, "An operation ended that was not running"),
        (_a_second_change_that_is_not_a_delete, "This is a second planned change for one resource"),
        (_a_second_end_before_the_second_start, "This operation ended before it started"),
    ],
    ids=[
        "a start without an id",
        "one object started twice",
        "more ends than starts",
        "a second change",
        "an end before its start",
    ],
)
def test_a_log_that_cannot_be_matched_to_the_objects_is_refused(
    tmp_path: Path, change: Callable[[Apply], None], message: str
) -> None:
    apply = Apply("deposed-cleared")
    change(apply)
    with pytest.raises(InvalidInputError, match=message):
        apply.read(tmp_path)
