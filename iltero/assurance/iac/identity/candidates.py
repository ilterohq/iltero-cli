"""What a tool says identifies one resource, in words that do not depend on the tool.

A reader of a tool's output (Terraform's state or plan, later a cloud-side
tool) turns each resource it sees into one ``IdentityCandidates``: the
provider, the resolver that claims that provider, the resource type as that
resolver names it, and the identifier it read. The cloud's resolver builds them from what the reader took, and
decides from them alone. So it never knows which tool they came from, and two
tools that read the same cloud resource arrive at the same identity. A name
is never a candidate, because two resources can share one.

A resource the applied plan means to remove is a ``PlannedDeparture``. It
becomes a ``Departure`` — an object that did leave the state, and how — only
where the apply's outcome is known. ``departures`` makes that match. It reads
only the contract's applied changes, so every tool's reconciliation uses it.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from iltero_schemas.models.iac.deployment import AppliedChange, Removal

from iltero.core.exceptions import InvalidInputError

# The actions that make an object leave the state when the change is made.
LEAVING_ACTIONS = frozenset({"delete", "replace", "forget"})
# Why a value where the identifier goes was not kept: it holds a value the tool marks
# sensitive, or it is not an identifier of the resource's type.
Withheld = Literal["sensitive", "invalid"]


@dataclass(frozen=True, repr=False)
class IdentityCandidates:
    """The identifier one resource was read with, already checked to be one of its type."""

    # The provider that manages the resource, by the full source address the tool gives. It only describes the
    # resource. It never picks the resolver.
    provider: str
    # The name of the resolver that recognised the provider as its cloud's own, or ``None`` when none did.
    # Only this resolver decides the resource's identity.
    resolver: str | None
    # The resolver's word for the type, or ``None`` when no resolver knows it.
    resource_type: str | None
    # The value that names this one cloud resource, or ``None``. Two resources are the same when it is equal.
    # Its resolver took it only from the cloud's own provider, and only when it is of exactly this type.
    # For AWS it is the resource's ARN (Amazon Resource Name).
    identifier: str | None
    # Why a value that was there was not kept; ``None`` when nothing was withheld.
    withheld: Withheld | None

    def __repr__(self) -> str:
        found = self.identifier is not None
        return f"IdentityCandidates({self.provider!r}, {self.resolver!r}, {self.resource_type!r}, identifier={found})"


@dataclass(frozen=True)
class Found:
    """One resource a reader found in the state: its address, and what identifies it."""

    address: str
    candidates: IdentityCandidates


@dataclass(frozen=True)
class PlannedDeparture:
    """An object the applied plan means to take out of the state, by what identified it before the apply."""

    address: str
    candidates: IdentityCandidates


@dataclass(frozen=True)
class Departure:
    """An object that did leave the state in the apply, and how it left."""

    address: str
    candidates: IdentityCandidates
    removal: Removal


def departures(planned: Sequence[PlannedDeparture], applied: Sequence[AppliedChange]) -> tuple[Departure, ...]:
    """The planned departures the apply made, each with how it left. The two lists must name the same changes."""
    leaving = {change.address: change for change in applied if change.action in LEAVING_ACTIONS}
    if {departure.address for departure in planned} != set(leaving):
        raise InvalidInputError("The applied changes and the plan do not name the same removals.")
    return tuple(
        Departure(departure.address, departure.candidates, leaving[departure.address].removal)
        for departure in planned
        if leaving[departure.address].left_the_state
    )
