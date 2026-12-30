"""What identifies a resource whatever tool read it, and which planned removals the apply made."""

from __future__ import annotations

import pytest
from iltero_schemas.models.iac.deployment import AppliedChange

from iltero.assurance.iac.identity.candidates import IdentityCandidates, PlannedDeparture, departures
from iltero.core.exceptions import InvalidInputError
from tests.unit.assurance.iac.identity.conftest import BUCKET, applied_change, bucket

NOTHING = IdentityCandidates("registry.terraform.io/hashicorp/random", None, None, None, None)


def test_the_identifier_resources_are_compared_by_is_the_arn_today() -> None:
    assert bucket().identifier == BUCKET
    assert bucket(None, withheld="sensitive").identifier is None and NOTHING.identifier is None


@pytest.mark.parametrize(
    "change",
    [
        applied_change("a.x", "delete", ["delete"], "errored"),
        applied_change("a.x", "delete", ["delete"], "not_attempted"),
        applied_change("a.x", "forget", [], "not_attempted"),
    ],
    ids=["delete failed", "delete never started", "forget never done"],
)
def test_a_planned_removal_the_apply_did_not_make_is_not_listed(change: AppliedChange) -> None:
    assert departures([PlannedDeparture("a.x", NOTHING)], [change]) == ()


def test_a_replacement_that_only_forgets_its_old_object_lists_it_as_forgotten() -> None:
    replaced = applied_change("a.x", "replace", ["create"], "applied")
    (departure,) = departures([PlannedDeparture("a.x", NOTHING)], [replaced])
    assert departure.removal == "forgotten"


@pytest.mark.parametrize(
    "applied",
    [[], [applied_change("a.y", "delete", ["delete"], "applied")]],
    ids=["a planned removal the apply never names", "a removal the plan never planned"],
)
def test_the_plan_and_the_apply_must_name_the_same_removals(applied: list[AppliedChange]) -> None:
    with pytest.raises(InvalidInputError, match="do not name the same removals"):
        departures([PlannedDeparture("a.x", NOTHING)], applied)
