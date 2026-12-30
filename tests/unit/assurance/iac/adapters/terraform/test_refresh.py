"""The refresh-only plan reader: four real readings taken after an apply, and the plans it refuses."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from iltero.assurance.iac.adapters.terraform.name import TOOL_NAME
from iltero.assurance.iac.adapters.terraform.refresh import load_refresh_plan
from iltero.assurance.iac.adapters.terraform.state import load_state
from iltero.core.exceptions import InvalidInputError
from tests.conftest import TERRAFORM_FIXTURES

REFRESH = TERRAFORM_FIXTURES / "refresh"


def _edited(tmp_path: Path, name: str, **changes: Any) -> Path:
    """A copy of a real reading with ``changes`` made to its top level; ``None`` removes a key."""
    document = json.loads((REFRESH / name).read_bytes())
    for key, value in changes.items():
        if value is None:
            document.pop(key)
        else:
            document[key] = value
    path = tmp_path / name
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def test_a_reading_with_nothing_changed_since_the_apply_names_no_difference() -> None:
    reading = load_refresh_plan(REFRESH / "verified.refresh-1.json")
    assert reading.differences == ()
    assert (reading.tool, reading.tool_version, reading.taken_at) == (TOOL_NAME, "1.14.0", "2026-10-29T02:28:13Z")
    assert (
        reading.source_digest
        == "sha256:" + hashlib.sha256((REFRESH / "verified.refresh-1.json").read_bytes()).hexdigest()
    )


def test_a_file_edited_after_the_apply_reads_as_a_resource_that_is_gone() -> None:
    assert load_refresh_plan(REFRESH / "drifted.refresh-1.json").differences == (("local_file.manifest", "deleted"),)


def test_the_state_read_back_holds_the_resources_the_apply_left() -> None:
    reading = load_refresh_plan(REFRESH / "verified.refresh-2.json")
    left = load_state(REFRESH / "verified.state.json")
    assert [found.address for found in reading.state.resources] == [found.address for found in left.resources]


def test_a_resource_whose_values_changed_reads_as_changed(tmp_path: Path) -> None:
    drift = json.loads((REFRESH / "drifted.refresh-1.json").read_bytes())["resource_drift"]
    drift[0]["change"]["actions"] = ["update"]
    path = _edited(tmp_path, "drifted.refresh-1.json", resource_drift=drift)
    assert load_refresh_plan(path).differences == (("local_file.manifest", "changed"),)


def test_a_data_source_that_reads_differently_is_not_a_drifted_resource(tmp_path: Path) -> None:
    drift = json.loads((REFRESH / "drifted.refresh-1.json").read_bytes())["resource_drift"]
    drift[0]["mode"] = "data"
    assert load_refresh_plan(_edited(tmp_path, "drifted.refresh-1.json", resource_drift=drift)).differences == ()


@pytest.mark.parametrize(
    ("changes", "says"),
    [
        ({"timestamp": None}, "missing timestamp"),
        ({"prior_state": None}, "missing prior_state"),
        ({"timestamp": "yesterday"}, "timestamp is not a time"),
        ({"errored": True}, "failed or is incomplete"),
        ({"complete": False}, "failed or is incomplete"),
        ({"format_version": "2.0"}, "format version is not supported"),
        ({"resource_changes": [{"change": {"actions": ["create"]}}]}, "Give a refresh-only plan"),
    ],
    ids=["no time", "no state", "a time Terraform never writes", "errored", "incomplete", "a newer format", "a change"],
)
def test_a_file_that_is_not_a_whole_refresh_only_reading_is_refused(
    tmp_path: Path, changes: dict[str, Any], says: str
) -> None:
    with pytest.raises(InvalidInputError, match=says):
        load_refresh_plan(_edited(tmp_path, "verified.refresh-1.json", **changes))


@pytest.mark.parametrize(
    ("actions", "says"),
    [
        (["create"], "A refresh-only plan does not write these actions"),
        (None, "A refresh-only plan does not write these actions"),
    ],
    ids=["create", "no actions"],
)
def test_a_drift_with_actions_a_refresh_never_writes_is_refused(tmp_path: Path, actions: Any, says: str) -> None:
    drift = json.loads((REFRESH / "drifted.refresh-1.json").read_bytes())["resource_drift"]
    drift[0]["change"]["actions"] = actions
    with pytest.raises(InvalidInputError, match=says):
        load_refresh_plan(_edited(tmp_path, "drifted.refresh-1.json", resource_drift=drift))


def test_one_address_that_drifts_twice_is_refused(tmp_path: Path) -> None:
    drift = json.loads((REFRESH / "drifted.refresh-1.json").read_bytes())["resource_drift"]
    with pytest.raises(InvalidInputError, match="This is a second drift entry for one address"):
        load_refresh_plan(_edited(tmp_path, "drifted.refresh-1.json", resource_drift=drift * 2))


def test_a_plan_that_applies_nothing_but_lists_no_op_changes_is_read(tmp_path: Path) -> None:
    unchanged = [{"address": "random_id.suffix", "change": {"actions": ["no-op"]}}]
    path = _edited(tmp_path, "verified.refresh-1.json", resource_changes=unchanged)
    assert load_refresh_plan(path).differences == ()
