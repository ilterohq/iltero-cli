"""Build one unit's identity record from the candidates its readers found.

This is the one place a resource's address in the IaC tool meets a cloud
identity. Every resource of the state is resolved or unresolved. Every object
that left the state is listed with how it left. An identity two addresses claim
is resolved for neither. The candidates arrive as plain values, so this module
never depends on how they were read. Each one is decided by the resolver
that claimed its provider. The resolvers are handed in, so this module names
no cloud.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from iltero_schemas.models.iac.deployment import Apply, StateSource
from iltero_schemas.models.iac.resource_identities import (
    CloudSide,
    IacSide,
    IdentityRecord,
    IdentitySources,
    PlanSource,
    RemovedIdentity,
    RemovedUnresolved,
    ResolvedIdentity,
    Resolver,
    StateReadFrom,
    Unresolved,
    UnresolvedReason,
)
from iltero_schemas.models.iac.tools.variants import IdentityToolData

from iltero.assurance.iac.identity.candidates import Departure, Found, IdentityCandidates
from iltero.assurance.iac.identity.resolver import CloudResolver


@dataclass(frozen=True)
class Removal:
    """What left the state in the apply: the applied plan it was read from, each departure, and the apply itself."""

    plan: PlanSource
    departures: Sequence[Departure]
    apply: Apply


def _resolve(candidates: IdentityCandidates, resolvers: Mapping[str, CloudResolver]) -> CloudSide | UnresolvedReason:
    """The identity the resolver that claimed the candidates decides, or the first reason there is none.

    The first two reasons are decided here, for every cloud: a type no
    resolver knows has ``no_resolver``, and a known type whose provider no
    resolver claims has ``provider_untrusted``. The claiming resolver decides
    every later reason.
    """
    if candidates.resource_type is None:
        return "no_resolver"
    if candidates.resolver is None:
        return "provider_untrusted"
    resolver = resolvers.get(candidates.resolver)
    if resolver is None:
        raise ValueError(f"the candidates name the resolver {candidates.resolver!r}, which is not registered")
    return resolver.resolve(candidates)


def _recorded(resolvers: Mapping[str, CloudResolver]) -> list[Resolver]:
    """Every resolver the record was built with, sorted by provider, so a reader sees what each could bind."""
    return [resolvers[name].record() for name in sorted(resolvers)]


def _resolved(
    found: Sequence[Found], resolvers: Mapping[str, CloudResolver]
) -> list[tuple[str, CloudSide | UnresolvedReason]]:
    """Each resource's identity, with any identity two resources claim made unresolved for both."""
    outcomes = [(entry.address, _resolve(entry.candidates, resolvers)) for entry in found]
    # A reason is a plain string. Anything else is a cloud identity.
    claims = Counter(_key(outcome) for _, outcome in outcomes if not isinstance(outcome, str))
    return [
        (
            address,
            "identifier_ambiguous" if not isinstance(outcome, str) and claims[_key(outcome)] > 1 else outcome,
        )
        for address, outcome in sorted(outcomes, key=lambda pair: pair[0])
    ]


def _key(side: CloudSide) -> tuple[str, str, str]:
    """What makes two cloud identities the same: the cloud, the identifier's scheme and its value."""
    return (side.provider, side.identifier.scheme, side.identifier.value)


def build_identity_record(
    *,
    unit: str,
    state: StateSource,
    read_from: StateReadFrom,
    current: Sequence[Found],
    removal: Removal | None,
    tool_data: IdentityToolData,
    resolvers: Mapping[str, CloudResolver],
) -> IdentityRecord:
    """Every resource of the state resolved or unresolved, and every object that left it, with how it left."""
    resolved: list[ResolvedIdentity] = []
    unresolved: list[Unresolved] = []
    for address, outcome in _resolved(current, resolvers):
        if isinstance(outcome, str):
            unresolved.append(Unresolved(address=address, reason=outcome))
        else:
            side = IacSide(tool=state.tool, unit=unit, address=address)
            resolved.append(ResolvedIdentity(iac=side, cloud=outcome, resolution="resolved"))
    removed: list[RemovedIdentity] = []
    removed_unresolved: list[RemovedUnresolved] = []
    departures = removal.departures if removal is not None else ()
    how_left = {departure.address: departure.removal for departure in departures}
    gone = [Found(departure.address, departure.candidates) for departure in departures]
    for address, outcome in _resolved(gone, resolvers):
        if isinstance(outcome, str):
            removed_unresolved.append(RemovedUnresolved(address=address, reason=outcome, removal=how_left[address]))
        else:
            side = IacSide(tool=state.tool, unit=unit, address=address)
            removed.append(RemovedIdentity(iac=side, cloud=outcome, resolution="resolved", removal=how_left[address]))
    checked = removal is not None
    return IdentityRecord(
        sources=IdentitySources(state=state, read_from=read_from, plan=removal.plan if removal is not None else None),
        resolvers=_recorded(resolvers),
        resolved=resolved,
        unresolved=unresolved,
        # Without the applied plan, what left the state was not checked: null, never an empty "none".
        removed=removed if checked else None,
        removed_unresolved=removed_unresolved if checked else None,
        tool_data=tool_data,
    )
