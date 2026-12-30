"""The plan adapter over the shapes fixture: aliased providers, count modules, write-only, count = 0, -target."""

from __future__ import annotations

from typing import Any

import pytest
from iltero_schemas.redaction.common.paths import dotted

from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.readings import PlanReading
from tests.conftest import TERRAFORM_FIXTURES

FIXTURES = TERRAFORM_FIXTURES


@pytest.fixture(scope="module")
def outcome() -> PlanReading:
    return load_plan(FIXTURES / "plan-shapes.json")


@pytest.fixture(scope="module")
def by_address(outcome: PlanReading) -> dict[str, dict[str, Any]]:
    return {r["address"]: r for r in outcome.observation["resources"]}


def _via(resource: dict[str, Any]) -> list[tuple[str, str, str, list[str]]]:
    return [(e["address"], e["relation"], e["tool_data"]["match"], e["via"]) for e in resource["related"]]


def test_both_sides_of_one_rule_and_a_data_source_are_related(by_address: dict[str, dict[str, Any]]) -> None:
    assert _via(by_address["aws_security_group.sg"]) == [
        ("aws_security_group_rule.r", "configures", "instance", ["security_group_id"])
    ]
    assert _via(by_address["aws_security_group.sg2"]) == [
        ("aws_security_group_rule.r", "configures", "instance", ["source_security_group_id"])
    ]
    assert _via(by_address["aws_s3_bucket.b"]) == [
        ("aws_s3_bucket_policy.bp", "configures", "instance", ["bucket"]),
        ("data.aws_iam_policy_document.d", "targets", "instance", ["statement"]),
    ]


def test_nested_blocks_depends_on_and_provisioners_carry_references(by_address: dict[str, dict[str, Any]]) -> None:
    assert _via(by_address["aws_subnet.s"]) == [("aws_lb.lb", "targets", "instance", ["subnet_mapping"])]
    vpc = {address: via for address, _, _, via in _via(by_address["aws_vpc.v"])}
    assert vpc["aws_lb.lb"] == ["depends_on"] and vpc["aws_s3_bucket.b"] == ["provisioner"]
    assert "aws_subnet.via_local" not in vpc  # a reference through ``locals`` is not in the plan


def test_a_module_output_relates_the_root_resource_to_the_module_resource(
    by_address: dict[str, dict[str, Any]],
) -> None:
    assert _via(by_address["module.p.aws_kms_key.k"]) == [
        ("aws_kms_alias.al", "targets", "instance", ["target_key_id"])
    ]


def test_count_modules_relate_within_their_own_index(by_address: dict[str, dict[str, Any]]) -> None:
    for index in (1, 10):
        assert _via(by_address[f"module.m[{index}].terraform_data.a"]) == [
            (f"module.m[{index}].terraform_data.b", "targets", "instance", ["input"])
        ]


def test_write_only_attributes_are_present_but_marked(outcome: PlanReading) -> None:
    marks = {dotted(m.path): m.reason for m in outcome.document_marks}
    assert marks["resource_changes[1].change.after.password_wo"] == "declared_sensitive"
    assert (
        marks["configuration.root_module.resources[0].expressions.password_wo.constant_value"] == "declared_sensitive"
    )
    assert marks["variables.wo.value"] == "declared_sensitive"


def test_every_provider_block_and_provisioner_is_marked(outcome: PlanReading) -> None:
    marks = {dotted(m.path): m.reason for m in outcome.document_marks}
    for provider in ("aws", "aws.west", "module.p:aws"):
        assert marks[f"configuration.provider_config.{provider}.expressions.secret_key"] == "provider_configuration"
    assert marks["configuration.root_module.resources[4].provisioners[0].expressions"] == "provisioner_configuration"


def test_a_configured_resource_with_no_instance_has_every_value_marked(outcome: PlanReading) -> None:
    marks = {dotted(m.path): m.reason for m in outcome.document_marks}
    assert marks["configuration.root_module.resources[9].expressions.value.constant_value"] == "unplanned_configuration"
    # A planned resource's fixed values are hidden as the plan repeating its configuration, not as unplanned ones.
    assert marks["configuration.root_module.resources[4].expressions.bucket.constant_value"] == "configuration_value"


def test_a_targeted_plan_is_incomplete_and_hides_what_it_left_out() -> None:
    outcome = load_plan(FIXTURES / "plan-shapes-targeted.json")
    assert outcome.observation["complete"] is False and len(outcome.observation["resources"]) == 5
    marks = {dotted(m.path): m.reason for m in outcome.document_marks}
    assert (
        marks["configuration.root_module.resources[0].expressions.password_wo.constant_value"]
        == "unplanned_configuration"
    )
    assert (
        marks[
            "configuration.root_module.module_calls.m.module.module_calls.n.module.resources[0].expressions.input.constant_value"
        ]
        == "unplanned_configuration"
    )
