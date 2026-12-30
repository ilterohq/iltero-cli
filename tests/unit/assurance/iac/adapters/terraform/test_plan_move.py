"""The plan adapter over a plan against prior state: renames, re-keyed instances, forget, delete, update, replace."""

from __future__ import annotations

from typing import Any

import pytest
from iltero_schemas.redaction.common.paths import dotted

from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.readings import PlanReading
from tests.conftest import TERRAFORM_FIXTURES

FIXTURE = TERRAFORM_FIXTURES / "plan-move.json"


@pytest.fixture(scope="module")
def outcome() -> PlanReading:
    return load_plan(FIXTURE)


@pytest.fixture(scope="module")
def by_address(outcome: PlanReading) -> dict[str, dict[str, Any]]:
    return {r["address"]: r for r in outcome.observation["resources"]}


def test_every_action_word_is_read_from_real_output(by_address: dict[str, dict[str, Any]]) -> None:
    assert {address: r["action"] for address, r in by_address.items()} == {
        "terraform_data.kept_outside": "forget",
        "terraform_data.rebuilt": "replace",
        "terraform_data.retired": "delete",
        "terraform_data.service": "no-op",
        "terraform_data.settings": "update",
        'terraform_data.worker["primary"]': "update",
        'terraform_data.worker["secondary"]': "update",
    }


def test_a_renamed_resource_is_the_same_object_at_its_new_address(by_address: dict[str, dict[str, Any]]) -> None:
    service = by_address["terraform_data.service"]
    assert service["tool_data"]["previous_address"] == "terraform_data.app" and service["action"] == "no-op"
    assert service["before"]["id"] == service["after"]["id"]
    assert "terraform_data.app" not in by_address


def test_count_to_for_each_moves_carry_the_old_index(by_address: dict[str, dict[str, Any]]) -> None:
    assert by_address['terraform_data.worker["primary"]']["tool_data"]["previous_address"] == "terraform_data.worker[0]"
    assert (
        by_address['terraform_data.worker["secondary"]']["tool_data"]["previous_address"] == "terraform_data.worker[1]"
    )


def test_forgotten_deleted_and_replaced_resources_say_why(by_address: dict[str, dict[str, Any]]) -> None:
    forgotten = by_address["terraform_data.kept_outside"]
    assert forgotten["tool_data"]["action_reason"] == "delete_because_no_resource_config" and forgotten["after"] is None
    assert by_address["terraform_data.retired"]["after"] is None
    assert by_address["terraform_data.rebuilt"]["tool_data"]["action_reason"] == "replace_because_cannot_update"
    assert by_address["terraform_data.rebuilt"]["before"]["triggers_replace"] == ["generation-1"]


def test_marks_cover_before_values_and_the_prior_state(outcome: PlanReading) -> None:
    marks = {dotted(m.path): m.reason for m in outcome.marks}
    assert marks["resources[4].before.input.token"] == "declared_sensitive"
    assert marks["resources[4].after.input.token"] == "declared_sensitive"
    document = {dotted(m.path): m.reason for m in outcome.document_marks}
    assert document["resource_changes[4].change.before.input.token"] == "declared_sensitive"
    assert document["prior_state.values.root_module.resources[4].values.input.token"] == "declared_sensitive"
    assert ("prior_state", "values", "root_module", "resources", 4, "values") in outcome.document_anchors
