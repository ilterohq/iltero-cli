"""Building one unit's identity record: every resource bound or unresolved, every departure with its fate."""

from __future__ import annotations

from iltero_schemas.models.iac.resource_identities import IdentityRecord, ResourceIdentities
from iltero_schemas.models.providers.aws import AwsResourceType

from iltero.assurance.iac.identity.aws.resolver import RESOLVER_VERSION, AwsResolver
from iltero.assurance.iac.identity.candidates import Departure, Found, IdentityCandidates
from iltero.assurance.iac.identity.record import Removal, build_identity_record
from tests.unit.assurance.iac.identity.conftest import (
    BUCKET,
    OTHER_BUCKET,
    PLAN,
    QUIET_APPLY,
    STATE,
    bucket,
    no_deposed,
)

UNMANAGED = IdentityCandidates("registry.terraform.io/hashicorp/random", None, None, None, None)
S3: frozenset[AwsResourceType] = frozenset({"s3_bucket"})


def _record(
    current: list[Found], departures: list[Departure] | None = None, verified: frozenset[AwsResourceType] = S3
) -> IdentityRecord:
    return build_identity_record(
        unit="root",
        state=STATE,
        read_from="state_file",
        current=current,
        removal=None if departures is None else Removal(PLAN, departures, QUIET_APPLY),
        tool_data=no_deposed(after_apply=departures is not None),
        resolvers={AwsResolver.name: AwsResolver(verified)},
    )


def test_every_resource_is_bound_or_unresolved_in_address_order() -> None:
    record = _record(
        [Found("random_id.x", UNMANAGED), Found("aws_s3_bucket.b", bucket()), Found("aws_s3_bucket.a", bucket(None))]
    )
    assert [b.iac.address for b in record.resolved] == ["aws_s3_bucket.b"]
    assert [(u.address, u.reason) for u in record.unresolved] == [
        ("aws_s3_bucket.a", "identifier_missing"),
        ("random_id.x", "no_resolver"),
    ]


def test_the_record_names_its_resolver_once_with_what_was_verified() -> None:
    record = _record([Found("aws_s3_bucket.b", bucket())])
    assert [(r.provider, r.version, r.supported_resource_types) for r in record.resolvers] == [
        ("aws", RESOLVER_VERSION, ["s3_bucket"])
    ]


def test_one_arn_at_two_addresses_binds_neither() -> None:
    record = _record([Found("aws_s3_bucket.a", bucket()), Found("aws_s3_bucket.b", bucket())])
    assert record.resolved == []
    assert [(u.address, u.reason) for u in record.unresolved] == [
        ("aws_s3_bucket.a", "identifier_ambiguous"),
        ("aws_s3_bucket.b", "identifier_ambiguous"),
    ]


def test_an_object_that_left_is_listed_with_its_fate() -> None:
    record = _record(
        [Found("aws_s3_bucket.b", bucket(OTHER_BUCKET))],
        [
            Departure("aws_s3_bucket.b", bucket(), "deleted"),
            Departure("aws_s3_bucket.kept", bucket(None), "forgotten"),
        ],
    )
    assert record.removed is not None and record.removed_unresolved is not None
    assert [(r.iac.address, r.cloud.identifier.value, r.removal) for r in record.removed] == [
        ("aws_s3_bucket.b", BUCKET, "deleted")
    ]
    assert [(r.address, r.reason, r.removal) for r in record.removed_unresolved] == [
        ("aws_s3_bucket.kept", "identifier_missing", "forgotten")
    ]
    assert record.sources.plan == PLAN


def test_without_a_plan_what_left_the_state_is_not_checked() -> None:
    record = _record([Found("aws_s3_bucket.b", bucket())])
    assert record.sources.plan is None
    assert (record.removed, record.removed_unresolved, record.tool_data.deposed_deleted) == (None, None, None)


def test_the_shipped_verified_set_binds_nothing() -> None:
    record = _record([Found("aws_s3_bucket.b", bucket())], verified=frozenset())
    assert record.resolved == [] and record.unresolved[0].reason == "resolver_unverified"
    assert [resolver.supported_resource_types for resolver in record.resolvers] == [[]]


def test_the_record_makes_a_valid_document() -> None:
    record = _record(
        [Found("aws_s3_bucket.b", bucket())], [Departure("aws_s3_bucket.b", bucket(OTHER_BUCKET), "deleted")]
    )
    document = {
        "apiVersion": "iltero.com/v1",
        "kind": "ResourceIdentities",
        "unit": "root",
        "metadata": {"generator": {"name": "iltero", "version": "0.1.0"}},
        **record.model_dump(mode="json"),
    }
    ResourceIdentities.model_validate(document)
