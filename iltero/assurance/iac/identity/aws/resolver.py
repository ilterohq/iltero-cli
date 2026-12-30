"""Decide which AWS resource a tool's resource is, or why it cannot be said.

A tool's reader describes each resource in neutral words: the cloud whose own
provider manages it, its category from the contract's table, and the identifier
that provider wrote. This resolver's word for a type is the category's name. The
rules are the same for every tool:

- Only a type the resolver knows carries an identifier, only from AWS's own
  provider, and only its ARN (Amazon Resource Name). The ARN is kept when it
  is an ARN of exactly that type.
- A value the tool marks sensitive is never taken, and neither is an ARN that
  contains one. An ARN usually embeds the resource's name, and that name may
  be the sensitive value.
- For any other resource no value is taken at all. Some resources' id is the
  value they generate.

Deciding reads only ``IdentityCandidates``. It never knows which tool they
came from, so two tools reading the same resource reach the same identity. It
binds by the ARN alone, taken exactly as read. Building one from an id, a
region or an account would be a guess. A resource it cannot bind is
unresolved, with the first reason that holds, in the contract's order. The
first two reasons, ``no_resolver`` and ``provider_untrusted``, are decided in
``identity.record`` before this resolver is asked. Nothing is ever
inferred.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import ClassVar, Literal, get_args

from iltero_schemas.models.iac.resource_identities import UnresolvedReason
from iltero_schemas.models.providers.aws import (
    ARN_MAX_LENGTH,
    SCHEME_AWS_ARN,
    ArnIdentifier,
    AwsCloudSide,
    AwsResourceType,
    arn_matches,
)
from iltero_schemas.models.providers.aws import AwsResolver as AwsResolverRecord

from iltero.assurance.iac.identity.candidates import IdentityCandidates
from iltero.assurance.iac.identity.resolver import ToolResource
from iltero.assurance.text import is_plain_text

RESOLVER_NAME: Literal["aws"] = "aws"
# Raised whenever what the resolver binds changes. A rule below, an ARN rule in the contract, the
# contract's category table or the verified set can change it. It stays below 1.0 until the first release,
# while the rules still move.
RESOLVER_VERSION = "0.2.0"
_WITHHELD: dict[str, UnresolvedReason] = {"sensitive": "identifier_sensitive", "invalid": "identifier_invalid"}
# Every type the resolver has a word for, by that word. Each is the name of the category the contract gives it.
_TYPES: Mapping[str, AwsResourceType] = MappingProxyType({name: name for name in get_args(AwsResourceType)})


def _is_arn_of(resource_type: AwsResourceType, value: object) -> bool:
    """Whether ``value`` is plain text of a bounded length and an ARN of exactly ``resource_type``."""
    return is_plain_text(value, ARN_MAX_LENGTH) and arn_matches(resource_type, value)


@dataclass(frozen=True)
class AwsResolver:
    """The AWS resolver, with the resource types that may bind."""

    verified: frozenset[AwsResourceType]
    name: ClassVar[Literal["aws"]] = RESOLVER_NAME
    version: ClassVar[str] = RESOLVER_VERSION

    @property
    def categories(self) -> frozenset[str]:
        """Every AWS type the contract has a word for, which is the name of its category."""
        return frozenset(_TYPES)

    def candidates(self, resource: ToolResource) -> IdentityCandidates | None:
        """The candidates the resource gives, or ``None`` when it is neither AWS's nor in a category AWS knows."""
        # A category is the contract's word within one provider's list, so only one listed under ``aws`` is AWS's.
        known = _TYPES.get(resource.category) if resource.provider_name == self.name and resource.category else None
        if resource.cloud != self.name:
            return None if known is None else IdentityCandidates(resource.provider, None, known, None, None)
        if known is None:
            return IdentityCandidates(resource.provider, self.name, None, None, None)
        value = resource.identifier
        if value is None:
            return IdentityCandidates(resource.provider, self.name, known, None, None)
        if isinstance(value, str) and any(secret in value for secret in resource.sensitive):
            return IdentityCandidates(resource.provider, self.name, known, None, "sensitive")
        if _is_arn_of(known, value):
            return IdentityCandidates(resource.provider, self.name, known, value, None)
        return IdentityCandidates(resource.provider, self.name, known, None, "invalid")

    def resolve(self, candidates: IdentityCandidates) -> AwsCloudSide | UnresolvedReason:
        """The cloud identity the candidates name, or the reason there is none.

        ``identity.record`` hands over only candidates that name this
        resolver and a type, so the reasons before ``resolver_unverified`` are
        decided there.
        """
        resource_type = _TYPES.get(candidates.resource_type) if candidates.resource_type is not None else None
        if resource_type is None or resource_type not in self.verified:
            return "resolver_unverified"
        if candidates.withheld is not None:
            return _WITHHELD[candidates.withheld]
        if candidates.identifier is None:
            return "identifier_missing"
        return AwsCloudSide(
            provider=self.name,
            resource_type=resource_type,
            identifier=ArnIdentifier(scheme=SCHEME_AWS_ARN, value=candidates.identifier),
        )

    def record(self) -> AwsResolverRecord:
        """The resolver as an identity record names it."""
        return AwsResolverRecord(
            provider=self.name, version=self.version, supported_resource_types=sorted(self.verified)
        )
