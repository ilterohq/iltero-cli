"""The AWS resolver: an ARN taken exactly as read, or the first reason there is none."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any, get_args

import pytest
from iltero_schemas.categories import RESOURCE_CATEGORIES
from iltero_schemas.models.iac.resource_identities import UnresolvedReason
from iltero_schemas.models.providers.aws import AwsCloudSide, AwsResourceType, arn_matches

from iltero.assurance.iac.adapters.terraform.state import load_state
from iltero.assurance.iac.identity.aws.resolver import RESOLVER_VERSION, AwsResolver
from iltero.assurance.iac.identity.aws.verified import VERIFIED_AGAINST, VERIFIED_RESOLVERS
from iltero.assurance.iac.identity.candidates import IdentityCandidates
from iltero.assurance.iac.identity.record import _resolve
from tests.unit.assurance.iac.identity.conftest import AWS_PROVIDER, BUCKET, DATABASE, bucket

ALL: frozenset[AwsResourceType] = frozenset(get_args(AwsResourceType))
# The folder of real AWS captures, kept outside the repository; the pair tests are skipped without it.
CAPTURES = Path(os.environ["ILTERO_AWS_CAPTURES"]) if os.environ.get("ILTERO_AWS_CAPTURES") else None


def test_a_verified_type_with_its_arn_is_bound_to_exactly_that_arn() -> None:
    cloud = AwsResolver(frozenset({"s3_bucket"})).resolve(bucket())
    assert isinstance(cloud, AwsCloudSide)
    assert (cloud.provider, cloud.resource_type, cloud.identifier.scheme, cloud.identifier.value) == (
        "aws",
        "s3_bucket",
        "aws_arn",
        BUCKET,
    )


@pytest.mark.parametrize(
    ("candidates", "verified", "reason"),
    [
        (IdentityCandidates(AWS_PROVIDER, "aws", None, None, None), ALL, "no_resolver"),
        (
            IdentityCandidates("registry.terraform.io/someone/aws", None, "s3_bucket", None, None),
            ALL,
            "provider_untrusted",
        ),
        (bucket(), frozenset({"rds_instance"}), "resolver_unverified"),
        (bucket(None, withheld="sensitive"), ALL, "identifier_sensitive"),
        (bucket(None, withheld="invalid"), ALL, "identifier_invalid"),
        (bucket(None), ALL, "identifier_missing"),
    ],
    ids=["no resolver", "untrusted provider", "unverified", "sensitive", "invalid", "missing"],
)
def test_a_resource_that_cannot_be_bound_says_why(
    candidates: IdentityCandidates, verified: frozenset[AwsResourceType], reason: UnresolvedReason
) -> None:
    assert _resolve(candidates, {AwsResolver.name: AwsResolver(verified)}) == reason


def test_the_reasons_are_checked_in_the_contracts_order() -> None:
    """An unknown type comes first, then a lookalike provider, then verification, then the identifier."""
    nothing = {AwsResolver.name: AwsResolver(frozenset())}
    assert _resolve(IdentityCandidates(AWS_PROVIDER, "aws", None, None, "invalid"), nothing) == "no_resolver"
    lookalike = IdentityCandidates("registry.terraform.io/someone/aws", None, "s3_bucket", None, "invalid")
    assert _resolve(lookalike, nothing) == "provider_untrusted"
    rds = IdentityCandidates(AWS_PROVIDER, "aws", "rds_instance", DATABASE, None)
    assert _resolve(rds, nothing) == "resolver_unverified"
    assert _resolve(bucket(None, withheld="sensitive"), nothing) == "resolver_unverified"


def test_the_record_names_the_resolver_its_version_and_its_verified_types_in_order() -> None:
    recorded = AwsResolver(frozenset({"s3_bucket", "iam_role"})).record()
    assert (recorded.provider, recorded.version, recorded.supported_resource_types) == (
        "aws",
        RESOLVER_VERSION,
        ["iam_role", "s3_bucket"],
    )


def test_the_resolver_s_word_for_each_type_is_an_aws_category_of_the_contract() -> None:
    """The resolver keeps no tool's type names: it knows the contract's categories, which every tool's table maps to."""
    assert AwsResolver(frozenset()).categories == ALL and ALL <= RESOURCE_CATEGORIES["aws"]


def test_the_resolver_version_moves_with_the_verified_set() -> None:
    """What the resolver binds is its rules and its verified set: changing either means a new version."""
    assert (RESOLVER_VERSION, VERIFIED_RESOLVERS) == (
        "0.2.0",
        frozenset({"iam_role", "kms_key", "rds_instance", "s3_bucket", "security_group"}),
    )


def _one(items: list[dict[str, Any]], key: str, value: str) -> dict[str, Any]:
    (item,) = [entry for entry in items if entry.get(key) == value]
    return item


# How each type's ARN is read from the AWS CLI's description, for the resource whose Terraform ``id`` is given.
# For an RDS instance that ``id`` is AWS's stable resource id, so it is matched to ``DbiResourceId``, not the name.
_CLOUD_ARN: dict[AwsResourceType, Callable[[dict[str, Any], str], str]] = {
    "iam_role": lambda cloud, name: cloud["Role"]["Arn"] if cloud["Role"]["RoleName"] == name else "",
    "kms_key": lambda cloud, key: cloud["KeyMetadata"]["Arn"] if cloud["KeyMetadata"]["KeyId"] == key else "",
    "rds_instance": lambda cloud, resource_id: _one(cloud["DBInstances"], "DbiResourceId", resource_id)[
        "DBInstanceArn"
    ],
    "s3_bucket": lambda cloud, bucket: _one(cloud["Buckets"], "Name", bucket)["BucketArn"],
    "security_group": lambda cloud, group: _one(cloud["SecurityGroups"], "GroupId", group)["SecurityGroupArn"],
}
# How many resources of its type a capture's state holds; one unless listed.
_RESOURCES_IN_PAIR: dict[AwsResourceType, int] = {"rds_instance": 2}
_HEX64 = re.compile(r"[0-9a-f]{64}")


def test_every_verified_type_names_the_capture_it_was_checked_against() -> None:
    """Runs everywhere: a type cannot be switched on without a dated capture, its provider, and both digests."""
    assert VERIFIED_RESOLVERS == frozenset(VERIFIED_AGAINST)
    for resource_type, capture in VERIFIED_AGAINST.items():
        assert capture.captured and capture.provider.startswith("hashicorp/aws "), resource_type
        assert _HEX64.fullmatch(capture.state_sha256) and _HEX64.fullmatch(capture.cloud_sha256), resource_type
        assert resource_type in _CLOUD_ARN, resource_type


@pytest.mark.skipif(CAPTURES is None, reason="ILTERO_AWS_CAPTURES names no folder of real AWS captures")
@pytest.mark.parametrize("resource_type", sorted(VERIFIED_AGAINST))
def test_a_verified_type_reaches_the_arn_the_cloud_gives_for_the_same_resource(resource_type: AwsResourceType) -> None:
    """The capture is the one the table names, and both sides name the same ARN for each resource of the type."""
    assert CAPTURES is not None
    pair = CAPTURES / "identity" / resource_type
    capture = VERIFIED_AGAINST[resource_type]
    assert hashlib.sha256((pair / "state.json").read_bytes()).hexdigest() == capture.state_sha256
    assert hashlib.sha256((pair / "cloud.json").read_bytes()).hexdigest() == capture.cloud_sha256
    matching = [f for f in load_state(pair / "state.json").resources if f.candidates.resource_type == resource_type]
    expected = _RESOURCES_IN_PAIR.get(resource_type, 1)
    assert len(matching) == expected, f"The {resource_type} pair holds {len(matching)} resources, not {expected}."
    state = json.loads((pair / "state.json").read_bytes())
    cloud = json.loads((pair / "cloud.json").read_bytes())
    for found in matching:
        (name,) = [
            r["values"]["id"] for r in state["values"]["root_module"]["resources"] if r["address"] == found.address
        ]
        resolved = AwsResolver(VERIFIED_RESOLVERS).resolve(found.candidates)
        assert isinstance(resolved, AwsCloudSide)
        assert resolved.identifier.value == _CLOUD_ARN[resource_type](cloud, name)


@pytest.mark.skipif(CAPTURES is None, reason="ILTERO_AWS_CAPTURES names no folder of real AWS captures")
def test_an_rds_instance_terraform_does_not_manage_is_not_bound() -> None:
    """The capture's four instances in one region are not all in this state, and only those in it are bound.

    Two are in this state, one belongs to another Terraform state, and one is not managed by Terraform. The
    resolver reads only the state, so this test pins what the capture holds, not a rule of the resolver.
    """
    assert CAPTURES is not None
    pair = CAPTURES / "identity" / "rds_instance"
    instances = json.loads((pair / "cloud.json").read_bytes())["DBInstances"]
    state = json.loads((pair / "state.json").read_bytes())
    in_state = {
        r["values"]["id"] for r in state["values"]["root_module"]["resources"] if r["type"] == "aws_db_instance"
    }
    bound = {
        r.identifier.value
        for f in load_state(pair / "state.json").resources
        if f.candidates.resource_type == "rds_instance"
        and isinstance(r := AwsResolver(VERIFIED_RESOLVERS).resolve(f.candidates), AwsCloudSide)
    }
    left_out = {i["DBInstanceArn"] for i in instances if i["DbiResourceId"] not in in_state}
    assert len(instances) == 4 and len(bound) == 2
    assert left_out and not left_out & bound


# One well-formed ARN per verified type, built from parts, and one near miss: the shape rules the
# resolver relies on come from the contract, so a change there shows up here.
_SAMPLES: dict[AwsResourceType, tuple[str, str]] = {
    "s3_bucket": (
        ":".join(("arn", "aws", "s3", "", "", "logs-bucket")),
        ":".join(("arn", "aws", "s3", "us-east-1", "", "logs-bucket")),
    ),
    "security_group": (
        ":".join(("arn", "aws", "ec2", "us-east-1", "1" * 12, "security-group/sg-0123456789abcdef0")),
        ":".join(("arn", "aws", "ec2", "us-east-1", "1" * 12, "security-group/sg-xyz")),
    ),
    "iam_role": (
        ":".join(("arn", "aws", "iam", "", "1" * 12, "role/app")),
        ":".join(("arn", "aws", "iam", "us-east-1", "1" * 12, "role/app")),
    ),
    "rds_instance": (
        ":".join(("arn", "aws", "rds", "us-east-1", "1" * 12, "db:app-database")),
        ":".join(("arn", "aws", "rds", "us-east-1", "1" * 12, "cluster:app-database")),
    ),
    "kms_key": (
        ":".join(("arn", "aws", "kms", "us-east-1", "1" * 12, "key/1234abcd-12ab-34cd-56ef-1234567890ab")),
        ":".join(("arn", "aws", "kms", "us-east-1", "1" * 12, "alias/app")),
    ),
}


@pytest.mark.parametrize("resource_type", sorted(VERIFIED_AGAINST))
def test_the_arn_shape_each_verified_type_relies_on_is_pinned(resource_type: AwsResourceType) -> None:
    good, near_miss = _SAMPLES[resource_type]
    assert arn_matches(resource_type, good) and not arn_matches(resource_type, near_miss)
