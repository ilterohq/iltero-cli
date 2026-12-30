"""The cloud resolvers the CLI can bind resources with.

Each cloud is a ``CloudResolver`` in ``RESOLVERS``. The rest of the CLI asks
this registry and never imports a cloud's module. An identity record lists
every registered resolver, one per cloud provider. Adding a cloud means
adding its variant to the contract, writing the cloud's module, adding it to
the source tuple below, and telling each IaC tool's reader which providers are
that cloud's own.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

from iltero_schemas.models.iac.resource_identities import MAX_RESOLVERS

from iltero.assurance.iac.identity.aws.resolver import AwsResolver
from iltero.assurance.iac.identity.aws.verified import VERIFIED_RESOLVERS
from iltero.assurance.iac.identity.candidates import IdentityCandidates
from iltero.assurance.iac.identity.resolver import CloudResolver, ToolResource

__all__ = ["RESOLVERS", "identity_candidates"]

# Every cloud resolver the CLI ships, each with the types verified for it.
_RESOLVERS: tuple[CloudResolver, ...] = (AwsResolver(VERIFIED_RESOLVERS),)


def _registry(resolvers: tuple[CloudResolver, ...]) -> Mapping[str, CloudResolver]:
    """The resolvers by name, read-only. Two with one name, or more than a record can list, stop the import."""
    registry: dict[str, CloudResolver] = {}
    for resolver in resolvers:
        if resolver.name in registry:
            raise ValueError(f"two cloud resolvers have the name {resolver.name!r}")
        registry[resolver.name] = resolver
    if len(registry) > MAX_RESOLVERS:
        raise ValueError(
            f"an identity record lists at most {MAX_RESOLVERS} resolvers, and {len(registry)} are registered"
        )
    return MappingProxyType(registry)


RESOLVERS: Mapping[str, CloudResolver] = _registry(_RESOLVERS)


def identity_candidates(resource: ToolResource) -> IdentityCandidates:
    """What identifies the resource, from the resolver that knows its provider or its type.

    No two resolvers know one provider or one type, so at most one answers.
    When none knows either, the candidates name the provider by its full
    source, name no resolver and carry nothing else.
    """
    for resolver in RESOLVERS.values():
        found = resolver.candidates(resource)
        if found is not None:
            return found
    return IdentityCandidates(resource.provider, None, None, None, None)
