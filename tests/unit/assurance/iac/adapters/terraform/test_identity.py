"""What Terraform says identifies a resource: one rule for the state and for the applied plan's ``before``."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.categories import TOOL_CATEGORIES

from iltero.assurance.iac.adapters.terraform.clouds import CLOUD_PROVIDERS, IDENTIFIER_KEYS, TYPES_NOT_CAPTURED
from iltero.assurance.iac.adapters.terraform.identity import candidates_of, planned_departures
from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.identity.candidates import IdentityCandidates
from iltero.assurance.iac.identity.resolvers import RESOLVERS
from iltero.core.exceptions import InvalidInputError
from tests.conftest import TERRAFORM_FIXTURES

AWS = "registry.terraform.io/hashicorp/aws"
BUCKET_ARN = ":".join(("arn", "aws", "s3", "", "", "logs-bucket"))


def test_the_real_change_names_every_object_it_means_to_remove() -> None:
    departures = planned_departures(load_plan(TERRAFORM_FIXTURES / "apply" / "change.plan.json"))
    assert [departure.address for departure in departures] == [
        'module.svc["worker"].terraform_data.instance[0]',
        'module.svc["worker"].terraform_data.instance[1]',
        "random_id.kept_outside",
        "random_id.retired",
        "random_password.db",
    ]
    assert all(d.candidates.resource_type is None and d.candidates.identifier is None for d in departures)


def _plan(tmp_path: Path, *changes: dict[str, Any]) -> Path:
    document = {
        "format_version": "1.2",
        "planned_values": {"root_module": {}},
        "configuration": {"root_module": {}},
        "resource_changes": list(changes),
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _bucket(actions: list[str], before: Any = None, before_sensitive: Any = False, **extra: Any) -> dict[str, Any]:
    change = {
        "actions": actions,
        "before": {"arn": BUCKET_ARN} if before is None else before,
        "after": None,
        "after_unknown": {},
        "after_sensitive": {},
        "before_sensitive": before_sensitive,
    }
    entry = {
        "address": "aws_s3_bucket.b",
        "mode": "managed",
        "type": "aws_s3_bucket",
        "name": "b",
        "provider_name": AWS,
        "change": change,
    }
    return {**entry, **extra}


def _departures(tmp_path: Path, *changes: dict[str, Any]) -> Any:
    return planned_departures(load_plan(_plan(tmp_path, *changes)))


@pytest.mark.parametrize(
    "actions",
    [["delete"], ["delete", "create"], ["create", "forget"], ["forget"]],
    ids=["delete", "replace", "replace forgetting the old object", "forget"],
)
def test_an_object_the_plan_removes_is_named_by_its_arn_before_the_apply(tmp_path: Path, actions: list[str]) -> None:
    (departure,) = _departures(tmp_path, _bucket(actions))
    assert (departure.address, departure.candidates.identifier) == ("aws_s3_bucket.b", BUCKET_ARN)


@pytest.mark.parametrize("actions", [["create"], ["update"], ["no-op"]], ids=["create", "update", "no-op"])
def test_a_change_that_keeps_its_object_is_not_a_departure(tmp_path: Path, actions: list[str]) -> None:
    assert _departures(tmp_path, _bucket(actions)) == ()


def test_a_destroyed_deposed_object_is_not_named(tmp_path: Path) -> None:
    assert _departures(tmp_path, _bucket(["delete"], deposed="00000001")) == ()


@pytest.mark.parametrize(
    ("before", "marking"),
    [
        ({"arn": BUCKET_ARN}, True),
        ({"arn": BUCKET_ARN}, {"arn": True}),
        ({"arn": BUCKET_ARN, "bucket": "logs-bucket"}, {"bucket": True}),
    ],
    ids=["everything", "the arn", "the name the arn embeds"],
)
def test_a_before_value_terraform_marks_sensitive_is_withheld(tmp_path: Path, before: Any, marking: Any) -> None:
    (departure,) = _departures(tmp_path, _bucket(["delete"], before, marking))
    assert departure.candidates.identifier is None and departure.candidates.withheld == "sensitive"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (_bucket(["delete"], before_sensitive="yes"), "This is not a sensitive marking that Terraform writes"),
        (_bucket(["delete"], before_sensitive=[True]), "This is not a sensitive marking that Terraform writes"),
        (_bucket(["delete"], before=[]), "before: This value is not an object"),
        (
            _bucket(["delete"], before_sensitive={"arn": "yes"}),
            "Terraform does not write a sensitive marking with this structure",
        ),
        (_bucket(["delete"], mode="data", address="data.aws_s3_bucket.b"), "other than a managed resource"),
        (_bucket(["delete"], address="aws_iam_role.r"), "address does not match its module, type and name"),
        (_bucket(["delete"], address="aws_s3_bucket.b\x1b[31m"), "not a resource address"),
        (_bucket(["delete"], provider_name=None), "provider_name value is not plain text"),
    ],
    ids=[
        "marking as text",
        "marking as a list",
        "before as a list",
        "arn marked with text",
        "a data source",
        "an address of another type",
        "a control character",
        "no provider",
    ],
)
def test_a_departure_the_state_reader_would_refuse_is_refused(
    tmp_path: Path, change: dict[str, Any], message: str
) -> None:
    with pytest.raises(InvalidInputError, match=message):
        _departures(tmp_path, change)


def test_two_changes_removing_one_resource_are_refused(tmp_path: Path) -> None:
    with pytest.raises(InvalidInputError, match="a second change that removes one resource"):
        _departures(tmp_path, _bucket(["delete"]), _bucket(["forget"]))


@pytest.mark.parametrize(
    ("resource_type", "provider", "values", "expected"),
    [
        ("aws_s3_bucket", AWS, {"arn": BUCKET_ARN}, (AWS, "aws", "s3_bucket", BUCKET_ARN, None)),
        ("aws_s3_bucket", AWS, {"arn": "logs"}, (AWS, "aws", "s3_bucket", None, "invalid")),
        ("aws_s3_bucket", AWS, {}, (AWS, "aws", "s3_bucket", None, None)),
        (
            "aws_s3_bucket",
            "registry.terraform.io/someone/aws",
            {"arn": BUCKET_ARN},
            ("registry.terraform.io/someone/aws", None, "s3_bucket", None, None),
        ),
        (
            "random_id",
            "registry.terraform.io/hashicorp/random",
            {"id": "K3E"},
            ("registry.terraform.io/hashicorp/random", None, None, None, None),
        ),
        (
            "aws_s3_bucket",
            AWS,
            {"id": "logs-bucket", "bucket": "logs-bucket", "region": "eu-west-1"},
            (AWS, "aws", "s3_bucket", None, None),
        ),
    ],
    ids=[
        "an arn of the type",
        "not an arn",
        "no arn",
        "another publisher",
        "a type no resolver knows",
        "never an arn built from parts",
    ],
)
def test_one_rule_names_what_identifies_a_resource(
    resource_type: str, provider: str, values: dict[str, Any], expected: tuple[Any, ...]
) -> None:
    found = candidates_of(resource_type, provider, values, {}, "test")
    assert (found.provider, found.resolver, found.resource_type, found.identifier, found.withheld) == expected


# Terraform never writes a number as a marking. The CLI reads the marking even when it could take no identifier.
MALFORMED = "Terraform does not write a sensitive marking with this structure"


def test_a_malformed_nested_marking_is_refused_on_a_resource_whose_arn_is_not_text() -> None:
    with pytest.raises(InvalidInputError, match=MALFORMED):
        candidates_of("aws_s3_bucket", AWS, {"arn": 5, "name": "logs-bucket"}, {"name": 7}, "test")


def test_a_malformed_nested_marking_is_refused_on_a_resource_with_no_arn() -> None:
    with pytest.raises(InvalidInputError, match=MALFORMED):
        candidates_of("aws_s3_bucket", AWS, {"name": "logs-bucket"}, {"name": 7}, "test")


def test_a_malformed_nested_marking_is_refused_on_a_resource_no_resolver_knows() -> None:
    with pytest.raises(InvalidInputError, match=MALFORMED):
        candidates_of("random_id", "registry.terraform.io/hashicorp/random", {"id": "K3E"}, {"id": 7}, "test")


def test_every_cloud_a_provider_is_named_for_has_a_resolver_and_an_identifier_key() -> None:
    assert set(CLOUD_PROVIDERS.values()) <= set(RESOLVERS)
    assert set(IDENTIFIER_KEYS) == set(CLOUD_PROVIDERS.values())


@pytest.mark.parametrize("registry", ["registry.terraform.io", "registry.opentofu.org"])
def test_aws_s_own_provider_from_either_registry_names_the_resource_by_its_arn(registry: str) -> None:
    provider = f"{registry}/hashicorp/aws"
    found = candidates_of("aws_s3_bucket", provider, {"arn": BUCKET_ARN}, False, "x")
    assert found == IdentityCandidates(provider, "aws", "s3_bucket", BUCKET_ARN, None)


def test_a_type_is_named_by_the_category_the_contract_s_table_gives_it() -> None:
    """A replica key is a KMS key to the contract's table, so the resolver names it as one."""
    key = ":".join(("arn", "aws", "kms", "eu-west-1", "1" * 12, "key/mrk-1234abcd12ab34cd56ef1234567890ab"))
    found = candidates_of("aws_kms_replica_key", AWS, {"arn": key}, False, "x")
    assert found == IdentityCandidates(AWS, "aws", "kms_key", key, None)


# Every Terraform type the contract's table gives one of the AWS resolver's categories. A change here changes what
# binds, so it is a decision about the resolver's version and its verified captures, never a silent widening.
BINDING_TYPES = {
    "aws_db_instance": "rds_instance",
    "aws_iam_role": "iam_role",
    "aws_kms_key": "kms_key",
    "aws_kms_replica_key": "kms_key",
    "aws_rds_cluster_instance": "rds_instance",
    "aws_s3_bucket": "s3_bucket",
    "aws_security_group": "security_group",
}


def test_the_terraform_types_that_reach_the_aws_resolver_are_pinned() -> None:
    table = TOOL_CATEGORIES["terraform"]["aws"]
    resolver = RESOLVERS["aws"]
    reaching = {name: category for name, category in table.items() if category in resolver.categories}
    assert {name: category for name, category in reaching.items() if name not in TYPES_NOT_CAPTURED} == BINDING_TYPES
    assert reaching.keys() >= TYPES_NOT_CAPTURED


@pytest.mark.parametrize("resource_type", sorted(TYPES_NOT_CAPTURED))
def test_a_type_no_capture_covers_gives_no_identifier(resource_type: str) -> None:
    found = candidates_of(resource_type, AWS, {"arn": BUCKET_ARN}, False, "x")
    assert found == IdentityCandidates(AWS, "aws", None, None, None)


@pytest.mark.parametrize(
    "provider",
    [
        "registry.terraform.io/someone/aws",
        "aws",
        "REGISTRY.terraform.io/hashicorp/aws",
        " registry.terraform.io/hashicorp/aws",
        "registry.terraform.io/hashicorp/aws/",
        "registry.terraform.io/hashicorp/\u0430ws",
    ],
    ids=["another-namespace", "bare", "case", "leading-space", "trailing-slash", "homoglyph"],
)
def test_a_provider_that_only_looks_like_aws_s_own_names_no_cloud_and_gives_no_identifier(provider: str) -> None:
    found = candidates_of("aws_s3_bucket", provider, {"arn": BUCKET_ARN}, False, "x")
    assert found.resolver is None and found.identifier is None
