"""What a plan's code shows of the arguments the plan does not know yet, read as the contract's sample plans expect."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.context.plan import plan_facts
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from tests.conftest import TERRAFORM, TERRAFORM_FIXTURES

FIELDS = ("arguments_left_out", "arguments_that_refer_to_a_resource")
CASES = [
    (field, case)
    for field in FIELDS
    for case in json.loads((VECTORS / field / "iac" / "cases.json").read_bytes())
    if case["tool"] == "terraform"
]


@pytest.mark.parametrize(("field", "case"), CASES, ids=[f"{field}-{case['name']}" for field, case in CASES])
def test_each_sample_plan_gives_the_list_the_contract_expects(tmp_path: Path, field: str, case: dict[str, Any]) -> None:
    plan = tmp_path / "plan.json"
    # The samples are cut from real plans, without the planned values, which every whole plan holds.
    plan.write_text(json.dumps({"planned_values": {}, **case["plan"]}), encoding="utf-8")
    listed = {each["address"]: each["tool_data"][field] for each in load_plan(plan).observation["resources"]}
    assert {address: listed[address] for address in case[field]} == case[field]


def test_every_resource_of_a_real_plan_carries_both_lists() -> None:
    resources = load_plan(TERRAFORM_FIXTURES / "plan-create.json").observation["resources"]
    assert resources and all(isinstance(each["tool_data"][field], list) for each in resources for field in FIELDS)
    assert any(each["tool_data"]["arguments_that_refer_to_a_resource"] for each in resources)


def test_a_sensitive_text_in_a_reference_is_hidden(tmp_path: Path) -> None:
    """The lists are read before redaction, so redaction must reach the names they hold."""
    secret = "a-secret-key-of-the-project"
    aws = "registry.terraform.io/hashicorp/aws"
    key = {"address": "aws_kms_key.a", "mode": "managed", "type": "aws_kms_key", "name": "a"}
    trail = {"address": "aws_cloudtrail.a", "mode": "managed", "type": "aws_cloudtrail", "name": "a"}
    changes = [
        _created(key, aws, after={"description": secret}, unknown={"tags_all": True}, sensitive={"description": True}),
        _created(trail, aws, after={}, unknown={"kms_key_id": True}, sensitive={}),
    ]
    code = [
        key,
        {
            **trail,
            "expressions": {
                "kms_key_id": {
                    "references": [f'aws_kms_key.a.tags_all["{secret}"]', "aws_kms_key.a.tags_all", "aws_kms_key.a"]
                }
            },
        },
    ]
    path = tmp_path / "plan.json"
    path.write_text(
        json.dumps(
            {
                "format_version": "1.2",
                "planned_values": {},
                "resource_changes": changes,
                "configuration": {"root_module": {"resources": code}},
            }
        ),
        encoding="utf-8",
    )
    reading = load_plan(path)
    listed = [each["tool_data"]["arguments_that_refer_to_a_resource"] for each in reading.observation["resources"]]
    assert secret in json.dumps(listed)
    facts = plan_facts(reading, TERRAFORM, policy_from_config(None), digests=TOOL_RUN_DIGESTS, saved_plan=None)
    assert facts.resources[1]["tool_data"]["arguments_that_refer_to_a_resource"]
    assert secret not in json.dumps(facts.tree)


def _created(resource: dict[str, Any], provider: str, *, after: Any, unknown: Any, sensitive: Any) -> dict[str, Any]:
    change = {"actions": ["create"], "before": None, "after": after, "after_unknown": unknown}
    return {
        **resource,
        "provider_name": provider,
        "change": {**change, "before_sensitive": False, "after_sensitive": sensitive},
    }


def test_an_input_made_after_the_deployment_lists_no_unknown_argument() -> None:
    planned = {
        "tool": "terraform",
        "action_reason": None,
        "arguments_left_out": ["ingress"],
        "arguments_that_refer_to_a_resource": [{"argument": "kms_key_id"}],
    }
    assert TERRAFORM.resource_data_after_deployment(planned) == {
        "tool": "terraform",
        "action_reason": None,
        "arguments_left_out": [],
        "arguments_that_refer_to_a_resource": [],
    }
    assert planned["arguments_left_out"] == ["ingress"]
