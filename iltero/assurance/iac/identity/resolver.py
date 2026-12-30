"""What every cloud resolver gives the CLI, in terms that name no cloud.

A cloud resolver decides which resource in one cloud a resource an IaC tool
names is. Each cloud the CLI knows is one module that implements
``CloudResolver``. The registry in ``identity.resolvers`` lists them. This
protocol lives apart from that registry because the registry imports each
cloud's module, and the rest of the CLI must be able to name the protocol
without importing any cloud.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from iltero_schemas.models.iac.resource_identities import CloudSide, Resolver, UnresolvedReason

from iltero.assurance.iac.identity.candidates import IdentityCandidates


@dataclass(frozen=True, repr=False)
class ToolResource:
    """One resource as an IaC tool's reader describes it to the cloud resolvers, in words that name no tool."""

    # The provider that manages it, by the full source address the tool gives. It only describes the resource.
    provider: str
    # The cloud whose own provider manages it, as the tool's reader recognised the source; ``None`` when the
    # provider is no cloud's own. Only that cloud's resolver may take an identifier from it.
    cloud: str | None
    # The provider's short name, such as ``aws``, which the contract's categories are listed under; ``None`` when the
    # source gives none.
    provider_name: str | None
    # The resource's neutral category, from the contract's table for the tool; ``None`` when the table gives none.
    category: str | None
    # The value the cloud's own provider wrote as the resource's identifier, as read; ``None`` when there is none.
    identifier: Any
    # Every string the tool marks sensitive in the resource's values. The tool's reader collects them for every
    # resource, before any resolver looks at it.
    sensitive: frozenset[str]

    def __repr__(self) -> str:
        return f"ToolResource({self.provider!r}, {self.cloud!r}, {self.provider_name!r}, {self.category!r})"


class CloudResolver(Protocol):
    """One cloud's resolver. It turns a tool's resource into candidates and decides the identity they name."""

    @property
    def name(self) -> str:
        """The resolver's name. It is its key in the registry and the provider its candidates name."""
        ...

    @property
    def version(self) -> str:
        """The version the record names. It changes whenever what the resolver binds changes."""
        ...

    @property
    def verified(self) -> frozenset[str]:
        """The resource types checked against real output. Only these types may be resolved."""
        ...

    @property
    def categories(self) -> frozenset[str]:
        """The neutral categories of its own provider that this resolver has a word for. Its provider is its name."""
        ...

    def candidates(self, resource: ToolResource) -> IdentityCandidates | None:
        """What identifies the resource, or ``None`` when it is neither this cloud's nor in a category it knows.

        The candidates name this resolver only when the resource's cloud is
        this resolver's own.
        """
        ...

    def resolve(self, candidates: IdentityCandidates) -> CloudSide | UnresolvedReason:
        """The cloud identity the candidates name, or the first reason there is none.

        It is handed only candidates that name this resolver and a type. The
        reasons that come before those two are decided in ``identity.record``.
        """
        ...

    def record(self) -> Resolver:
        """The resolver as an identity record names it: its provider, version and verified types."""
        ...
