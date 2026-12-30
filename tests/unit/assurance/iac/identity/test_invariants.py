"""The ten rules identity is held to, one named test each.

1. A Terraform address is not a cloud identity.
2. A tool's own resource id is not a cloud identity by itself.
3. Readers never correlate resources.
4. The resolver never knows which tool the candidates came from.
5. Nothing that decides identity reads a tool's output.
6. Exact authoritative identifiers correlate.
7. Names never correlate.
8. Missing authoritative identity is unresolved, never guessed.
9. Same address, different cloud resource: a different identity.
10. Different address, same cloud resource: the same identity.
"""

from __future__ import annotations

import dataclasses

from iltero_schemas.models.iac.resource_identities import CloudSide, IdentityRecord

from iltero.assurance.iac.adapters.terraform.identity import candidates_of
from iltero.assurance.iac.identity.aws.resolver import AwsResolver
from iltero.assurance.iac.identity.candidates import Departure, Found, IdentityCandidates
from iltero.assurance.iac.identity.record import Removal, build_identity_record
from iltero.assurance.iac.readings import StateReading
from tests import test_iac_layering
from tests.unit.assurance.iac.identity.conftest import (
    BUCKET,
    OTHER_BUCKET,
    PLAN,
    QUIET_APPLY,
    STATE,
    bucket,
    no_deposed,
)

AWS = "registry.terraform.io/hashicorp/aws"
S3 = AwsResolver(frozenset({"s3_bucket"}))


def _record(current: list[Found], departures: list[Departure] | None = None) -> IdentityRecord:
    return build_identity_record(
        unit="root",
        state=STATE,
        read_from="state_file",
        current=current,
        removal=None if departures is None else Removal(PLAN, departures, QUIET_APPLY),
        tool_data=no_deposed(after_apply=departures is not None),
        resolvers={S3.name: S3},
    )


def test_1_a_terraform_address_is_not_a_cloud_identity() -> None:
    """With no identifier, an address alone binds nothing; with one, the bound value is the identifier."""
    record = _record([Found("aws_s3_bucket.logs_bucket", bucket(None)), Found("aws_s3_bucket.b", bucket())])
    assert [u.reason for u in record.unresolved] == ["identifier_missing"]
    assert [b.cloud.identifier.value for b in record.resolved] == [BUCKET]


def test_2_a_tools_own_id_is_not_a_cloud_identity_by_itself() -> None:
    """Terraform's id for a bucket is its name; given in the ARN's place, it is refused, never bound."""
    found = candidates_of("aws_s3_bucket", AWS, {"id": "logs-bucket", "arn": "logs-bucket"}, {}, "test")
    assert S3.resolve(found) == "identifier_invalid"


def test_3_readers_never_correlate_resources() -> None:
    """A reader's output names each resource with its candidates; it carries no binding."""
    assert {field.name for field in dataclasses.fields(StateReading)} == {
        "tool",
        "tool_version",
        "resources",
        # What only the tool's own code reads, such as which objects it marked tainted. It links no two resources.
        "detail",
        "source_digest",
        # The strings the state marks sensitive, only to hide their copies. They name no resource.
        "sensitive_values",
        # The state as the tool wrote it, read only to take its digest.
        "document",
    }
    assert {field.name for field in dataclasses.fields(Found)} == {"address", "candidates"}


def test_4_the_resolver_never_knows_which_tool_the_candidates_came_from() -> None:
    """Candidates read from Terraform's values and ones any other reader builds give the same identity."""
    from_terraform = candidates_of("aws_s3_bucket", AWS, {"arn": BUCKET}, {}, "test")
    from_another_reader = IdentityCandidates("another-tool/aws", "aws", "s3_bucket", BUCKET, None)
    assert S3.resolve(from_terraform) == S3.resolve(from_another_reader)


def test_5_nothing_that_decides_identity_reads_a_tools_output() -> None:
    test_iac_layering.TestIacRules().test_identity_never_imports_the_readers()


def test_6_exact_identifiers_correlate() -> None:
    """The same ARN, read at another time under another address, is the same cloud resource."""
    first = _record([Found("aws_s3_bucket.a", bucket())]).resolved[0].cloud
    later = _record([Found("module.m.aws_s3_bucket.z", bucket())]).resolved[0].cloud
    assert first == later


def test_7_names_never_correlate() -> None:
    """Two buckets with the same name and tags but no ARN are never resolved, to each other or at all."""
    values = {"bucket": "logs-bucket", "tags": {"Name": "logs"}}
    twins = [Found(address, candidates_of("aws_s3_bucket", AWS, values, {}, "test")) for address in ("a.x", "a.y")]
    record = _record(twins)
    assert record.resolved == [] and {u.reason for u in record.unresolved} == {"identifier_missing"}


def test_8_missing_identity_is_unresolved_never_guessed() -> None:
    """An id, a name, a region and an account are all there; no ARN is built from them."""
    values = {"id": "logs-bucket", "bucket": "logs-bucket", "region": "eu-west-1", "account": "0" * 11 + "1"}
    assert S3.resolve(candidates_of("aws_s3_bucket", AWS, values, {}, "test")) == "identifier_missing"


def test_9_a_replacement_is_a_different_cloud_resource_at_the_same_address() -> None:
    record = _record(
        [Found("aws_s3_bucket.b", bucket(OTHER_BUCKET))],
        [Departure("aws_s3_bucket.b", bucket(BUCKET), "deleted")],
    )
    (new,), (old,) = record.resolved, record.removed
    assert new.iac.address == old.iac.address and new.cloud != old.cloud


def test_10_a_rename_is_the_same_cloud_resource_at_another_address() -> None:
    """The unit's identities before and after a rename: the addresses differ, the cloud resource does not."""
    before: CloudSide = _record([Found("aws_s3_bucket.old", bucket())]).resolved[0].cloud
    after: CloudSide = _record([Found("aws_s3_bucket.new", bucket())]).resolved[0].cloud
    assert before == after
