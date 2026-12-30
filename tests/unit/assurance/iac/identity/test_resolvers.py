"""The registry of cloud resolvers, how a tool's resource reaches one, and how the record picks one."""

from __future__ import annotations

from dataclasses import dataclass
from itertools import combinations
from typing import Any, ClassVar

import pytest
from iltero_schemas.models.iac.resource_identities import CloudSide, IdentityRecord, Resolver, UnresolvedReason

from iltero.assurance.iac.adapters.terraform.identity import candidates_of
from iltero.assurance.iac.identity import resolvers as resolvers_module
from iltero.assurance.iac.identity.aws.resolver import AwsResolver
from iltero.assurance.iac.identity.aws.verified import VERIFIED_RESOLVERS
from iltero.assurance.iac.identity.candidates import Found, IdentityCandidates
from iltero.assurance.iac.identity.record import _resolve, build_identity_record
from iltero.assurance.iac.identity.resolver import CloudResolver, ToolResource
from iltero.assurance.iac.identity.resolvers import _RESOLVERS, RESOLVERS, _registry, identity_candidates
from tests.unit.assurance.iac.identity.conftest import AWS_PROVIDER, BUCKET, STATE, bucket, no_deposed


@dataclass(frozen=True)
class _Fake:
    """A resolver that knows nothing and binds nothing."""

    verified: frozenset[str] = frozenset()
    name: ClassVar[str] = "fake"
    version: ClassVar[str] = "1.0.0"

    @property
    def categories(self) -> frozenset[str]:
        return frozenset()

    def candidates(self, resource: ToolResource) -> IdentityCandidates | None:
        return None

    def resolve(self, candidates: IdentityCandidates) -> CloudSide | UnresolvedReason:
        return "resolver_unverified"

    def record(self) -> Resolver:
        raise AssertionError("a record never names the fake resolver")


def _resource(provider: str, cloud: str | None, category: str | None, identifier: Any) -> ToolResource:
    return ToolResource(provider, cloud, provider.rsplit("/", 1)[-1], category, identifier, frozenset())


def _record(resources: list[Found], resolvers: dict[str, CloudResolver]) -> IdentityRecord:
    return build_identity_record(
        unit="root",
        state=STATE,
        read_from="state_file",
        current=resources,
        removal=None,
        tool_data=no_deposed(after_apply=False),
        resolvers=resolvers,
    )


class TestRegistry:
    def test_every_resolver_is_registered_once_under_its_name(self) -> None:
        assert len(RESOLVERS) == len(_RESOLVERS)
        assert all(key == resolver.name for key, resolver in RESOLVERS.items())

    def test_two_resolvers_with_one_name_are_refused(self) -> None:
        with pytest.raises(ValueError, match="two cloud resolvers have the name 'fake'"):
            _registry((_Fake(), _Fake()))

    def test_two_clouds_may_be_registered(self) -> None:
        assert set(_registry((_Fake(), AwsResolver(frozenset())))) == {"fake", "aws"}

    def test_more_resolvers_than_a_record_can_list_are_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(resolvers_module, "MAX_RESOLVERS", 1)
        with pytest.raises(ValueError, match="lists at most 1 resolvers, and 2 are registered"):
            _registry((_Fake(), AwsResolver(frozenset())))

    def test_the_registry_cannot_be_changed_after_import(self) -> None:
        with pytest.raises(TypeError):
            RESOLVERS["fake"] = _Fake()  # type: ignore[index]

    def test_aws_ships_with_the_verified_types(self) -> None:
        assert RESOLVERS["aws"] == AwsResolver(VERIFIED_RESOLVERS)

    def test_no_two_resolvers_know_one_category(self) -> None:
        """So which resolver answers never depends on the order they are registered in. Each claims its own cloud."""
        for first, second in combinations(RESOLVERS.values(), 2):
            assert first.categories.isdisjoint(second.categories)


class TestCandidates:
    def test_a_resolver_that_knows_the_resource_gives_its_candidates(self) -> None:
        found = identity_candidates(_resource(AWS_PROVIDER, "aws", "s3_bucket", BUCKET))
        assert found == IdentityCandidates(AWS_PROVIDER, "aws", "s3_bucket", BUCKET, None)

    def test_a_resource_no_resolver_knows_names_its_provider_and_nothing_else(self) -> None:
        provider = "registry.terraform.io/hashicorp/random"
        found = identity_candidates(_resource(provider, None, None, "K3E"))
        assert found == IdentityCandidates(provider, None, None, None, None)

    def test_a_resource_of_no_cloud_s_own_provider_gives_no_identifier(self) -> None:
        """Its category is known, so its type is named, but no resolver takes a value from someone else's provider."""
        provider = "registry.terraform.io/someone/aws"
        found = identity_candidates(_resource(provider, None, "s3_bucket", BUCKET))
        assert found == IdentityCandidates(provider, None, "s3_bucket", None, None)

    def test_a_category_is_aws_s_only_when_it_is_listed_under_aws(self) -> None:
        """A category is the contract's word within one provider's list; another cloud may use the same word."""
        provider = "registry.terraform.io/another/cloud"
        found = identity_candidates(ToolResource(provider, None, "cloud", "s3_bucket", BUCKET, frozenset()))
        assert found == IdentityCandidates(provider, None, None, None, None)

    def test_a_category_no_resolver_has_a_word_for_names_no_type(self) -> None:
        found = identity_candidates(_resource(AWS_PROVIDER, "aws", "kms_alias", "alias/app"))
        assert found == IdentityCandidates(AWS_PROVIDER, "aws", None, None, None)


class TestPicking:
    def test_the_resolver_that_claimed_the_candidates_decides(self) -> None:
        claimed = IdentityCandidates("some/provider", "fake", "thing", "id-1", None)
        assert _resolve(claimed, {"fake": _Fake()}) == "resolver_unverified"
        aws = _record([Found("aws_s3_bucket.a", bucket())], {"aws": AwsResolver(frozenset({"s3_bucket"}))})
        assert [b.cloud.identifier.value for b in aws.resolved] == [BUCKET]

    def test_a_known_type_no_resolver_claimed_is_untrusted(self) -> None:
        candidates = IdentityCandidates("registry.terraform.io/someone/aws", None, "s3_bucket", None, None)
        assert _resolve(candidates, {"fake": _Fake()}) == "provider_untrusted"

    def test_a_provider_named_like_a_resolver_is_untrusted_unless_that_resolver_claims_it(self) -> None:
        """A provider whose source is the bare word ``aws`` is not AWS's own provider, so its reader names no cloud.
        Its source names no host or namespace, so the contract gives it no short name and no category either."""
        found = candidates_of("aws_s3_bucket", "aws", {"arn": BUCKET}, False, "x")
        assert found == IdentityCandidates("aws", None, None, None, None)
        # With no category, no resolver can claim it.
        assert _resolve(found, RESOLVERS) == "no_resolver"

    def test_an_unknown_type_has_no_resolver(self) -> None:
        candidates = IdentityCandidates("registry.terraform.io/hashicorp/random", None, None, None, None)
        assert _resolve(candidates, {"fake": _Fake()}) == "no_resolver"

    def test_candidates_claimed_by_a_resolver_not_handed_in_are_refused(self) -> None:
        with pytest.raises(ValueError, match="name the resolver .aws., which is not registered"):
            _resolve(bucket(), {"fake": _Fake()})

    def test_the_record_names_the_one_registered_resolver(self) -> None:
        record = _record([], {"aws": AwsResolver(frozenset({"s3_bucket"}))})
        assert record.resolvers == [AwsResolver(frozenset({"s3_bucket"})).record()]
