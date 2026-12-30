"""The built-in checks each activity evaluates, as the installed contract ships them."""

from __future__ import annotations

from iltero_schemas.assertions import BUILT_INS
from iltero_schemas.change_types import ACTIVITIES
from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.assertions.built_in import DOCUMENTS, STAGE_OF, shipped_check_digest


def test_every_check_an_activity_always_evaluates_has_its_shipped_document() -> None:
    always = {
        assertion_id
        for activity in ACTIVITIES.values()
        for assertion_ids in activity.always_evaluated.values()
        for assertion_id in assertion_ids
    }
    assert set(DOCUMENTS) == always == set(STAGE_OF)


def test_each_shipped_check_is_read_as_the_contract_ships_it() -> None:
    assert {assertion_id: shipped_check_digest(assertion_id) for assertion_id in DOCUMENTS} == {
        assertion_id: shipped.digest for assertion_id, shipped in BUILT_INS.items()
    }


def test_each_shipped_check_belongs_to_one_stage_across_the_activities() -> None:
    stages: dict[str, set[Stage]] = {}
    for activity in ACTIVITIES.values():
        for stage, assertion_id in activity.always_evaluated.items():
            stages.setdefault(assertion_id, set()).add(stage)
    assert {assertion_id: len(found) for assertion_id, found in stages.items()} == dict.fromkeys(stages, 1)
