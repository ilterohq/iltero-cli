"""Decide which planned resources each reference names, and how certain that is.

``references.py`` says which configured resources each argument reads. Here each argument is judged on its own, by the
rules of the contract (``TerraformRelatedData``):

1. The plan shows the name the argument holds, and it is the resource's: the plan shows the link.
2. The references leave one planned resource the argument can name: the plan shows the link.
3. They leave the instances of one repeated resource, and one has the key the reference is read with: inferred. This
   does not apply to ``count.index`` between resources that have different numbers of instances.
4. Anything else: the plan does not show which resource the argument names.

A link several arguments make is as certain as the least certain of them. ``count``, ``for_each``, ``depends_on``,
``provisioner`` and ``module`` decide only when no argument makes the link.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final, NamedTuple

from iltero_schemas.models.iac.tools.terraform import ATTRIBUTES_THAT_NAME_A_RESOURCE

from iltero.assurance.iac.adapters.terraform.instances import (
    InstanceSteps,
    Named,
    Target,
    base_address,
    compatible_instances,
    configured_address,
    instance_numbers,
    instance_steps,
    module_steps,
    named_instances,
    repeated_addresses,
)
from iltero.assurance.iac.adapters.terraform.references import Written, configured_references
from iltero.assurance.iac.readings import NOT_AN_ARGUMENT
from iltero.core.exceptions import InvalidInputError

# How certain a link is, from the most to the least.
SHOWN: Final = 0
INFERRED: Final = 1
NOT_SHOWN: Final = 2

_REPLACED: Final = "replace"
_MANAGED: Final = "managed"
# The most links read from one plan. A place such as ``depends_on`` links every instance of a resource to every instance
# of another, so a small plan can ask for very many.
MAX_LINKS: Final = 500_000
# The most planned resources looked at to find those links. Each reference looks at every instance of what it names.
MAX_COMPARISONS: Final = 100_000_000


@dataclass(frozen=True)
class ShownText:
    """The texts the plan shows in one resource's own arguments. A value marked sensitive is never in them."""

    planned: Mapping[str, str]
    """The values after the change, or the values before it for a resource the plan removes."""
    before: Mapping[str, str]
    unknown: frozenset[str]
    """The arguments whose values are known only after the deployment, sensitive or not."""


class Related(NamedTuple):
    """A resource that refers to another one. ``source`` is its position in the plan."""

    source: int
    certainty: int
    via: tuple[str, ...]
    names_another: bool
    """Whether its arguments show that it is about another resource of this type."""
    moves_away: bool
    """Whether this is the setting as it was before the change, which takes it to another resource."""


@dataclass
class _Links:
    """What refers to one target from one source, while the places are read."""

    arguments: dict[str, int] = field(default_factory=dict)
    places: dict[str, int] = field(default_factory=dict)

    def certainty(self) -> int:
        return max((self.arguments or self.places).values())


@dataclass
class _Named:
    """The planned resources an argument or a place can name (``instances.Named``)."""

    possible: set[int] = field(default_factory=set)
    likely: set[int] = field(default_factory=set)
    shown: bool = True


class _Plan:
    """The plan's resources, with what is looked up in them for every reference."""

    def __init__(self, resources: Sequence[dict[str, Any]], shown: Sequence[ShownText]) -> None:
        self.resources = resources
        self.shown = shown
        self.steps: list[InstanceSteps] = [instance_steps(resource["address"]) for resource in resources]
        self.modules = [module_steps(resource["module"]) for resource in resources]
        self.bases = [base_address(resource["address"]) for resource in resources]
        live = [each for each in range(len(resources)) if resources[each]["deposed"] is None]
        self.numbers_before = instance_numbers(self.steps[at] for at in live if resources[at]["before"] is not None)
        self.numbers_after = instance_numbers(self.steps[at] for at in live if not self.is_removed(at))
        self.by_base: dict[str, list[int]] = {}
        # The managed resources by the known name other resources are tied to them with.
        self.by_name: dict[tuple[str, str, str], list[int]] = {}
        naming = set(ATTRIBUTES_THAT_NAME_A_RESOURCE.values())
        for index, resource in enumerate(resources):
            if resource["deposed"] is not None:
                continue
            self.by_base.setdefault(self.bases[index], []).append(index)
            for kind, attribute in naming:
                name = shown[index].planned.get(attribute)
                if resource["type"] == kind and resource["mode"] == _MANAGED and name is not None:
                    self.by_name.setdefault((kind, attribute, name), []).append(index)

    def is_removed(self, index: int) -> bool:
        return self.resources[index]["after"] is None

    def named_instances(self, target: Target, source: int, candidates: Iterable[tuple[int, InstanceSteps]]) -> Named:
        """The candidates ``target`` can name when the resource at ``source`` reads it. A resource the plan removes is
        judged by the numbers of instances before the change, as it is by its values before."""
        numbers = self.numbers_before if self.is_removed(source) else self.numbers_after
        return named_instances(target, self.steps[source], candidates, numbers)

    def names_another(self, source: int, argument: str, target: int) -> bool:
        """Whether the known value of ``argument`` is the name of another resource than ``target``."""
        kind, name = ATTRIBUTES_THAT_NAME_A_RESOURCE.get((self.resources[source]["type"], argument), (None, ""))
        if kind is None or self.resources[target]["type"] != kind:
            return False
        held, own = self.shown[source].planned.get(argument), self.shown[target].planned.get(name)
        return held is not None and own is not None and held != own

    def not_read_from(self, source: int, argument: str, target: int) -> bool:
        """Whether the known value of ``argument`` was not read from the name of ``target``. It names another resource,
        or it is shown while the name of ``target`` is known only after the deployment. In the second case the two names
        can still turn out equal, so this does not show that the resource is about another one."""
        if self.names_another(source, argument, target):
            return True
        kind, name = ATTRIBUTES_THAT_NAME_A_RESOURCE.get((self.resources[source]["type"], argument), (None, ""))
        if kind is None or self.resources[target]["type"] != kind or name not in self.shown[target].unknown:
            return False
        # The values before of a setting the plan removes can hold the name the target had.
        return self.shown[source].planned.get(argument) is not None and not self.is_removed(source)

    def has_the_name_of_another(self, source: int, target: int) -> bool:
        """Whether any known name ``source`` holds is the one of another resource than ``target``."""
        return any(self.names_another(source, argument, target) for _, argument in ATTRIBUTES_THAT_NAME_A_RESOURCE)

    def holds_the_name(self, source: int, argument: str, target: int, read: str | None) -> bool:
        """Whether the known value of ``argument`` is the one of ``target`` it is compared with: the name, where the
        contract says which attribute holds it, and otherwise the attribute the reference reads."""
        kind, name = ATTRIBUTES_THAT_NAME_A_RESOURCE.get((self.resources[source]["type"], argument), (None, ""))
        compared = name if kind is not None and self.resources[target]["type"] == kind else read
        held = self.shown[source].planned.get(argument)
        # An empty text names nothing.
        return bool(held) and compared is not None and held == self.shown[target].planned.get(compared)


class _Source:
    """One planned resource, and the links its configuration makes."""

    def __init__(self, plan: _Plan, index: int) -> None:
        self.plan = plan
        self.index = index
        self.links: dict[int, _Links] = {}
        self.unresolved: set[str] = set()
        self._resolved: set[str] = set()
        self.compared = 0

    def read(self, places: Iterable[Written]) -> None:
        written = list(places)
        for place, reads in written:
            if place not in NOT_AN_ARGUMENT:
                self._argument(place, reads)
        self._arguments_that_hold_a_name()
        by_argument = {self.plan.bases[at] for at, links in self.links.items() if links.arguments}
        for place, reads in written:
            if place in NOT_AN_ARGUMENT:
                self._place(place, reads, by_argument)
        self.unresolved -= self._resolved

    def _named(self, reads: Iterable[Any], argument: str | None) -> tuple[_Named, set[int]]:
        """The planned resources ``reads`` can name. Also the ones whose compared value the argument holds."""
        named = _Named()
        equal: set[int] = set()
        module = self.plan.modules[self.index]
        for target, attribute, shown in reads:
            base = configured_address(target)
            self.compared += 1 + len(self.plan.by_base.get(base, []))
            within = [
                (at, self.plan.steps[at])
                for at in self.plan.by_base.get(base, [])
                if compatible_instances(module, self.plan.modules[at])
            ]
            found = self.plan.named_instances(target, self.index, within)
            if not found.possible:
                self.unresolved.add(base)
                continue
            self._resolved.add(base)
            if argument is not None:
                others = {at for at in found.possible if self.plan.not_read_from(self.index, argument, at)}
                if others:
                    within = [each for each in within if each[0] not in others]
                    found = self.plan.named_instances(target, self.index, within)
            named.possible.update(found.possible)
            named.likely.update(found.likely)
            named.shown = named.shown and found.shown and shown
            if argument is not None:
                equal.update(
                    at for at in found.possible if self.plan.holds_the_name(self.index, argument, at, attribute)
                )
        return named, equal

    def _certainty(self, named: _Named) -> int:
        """Rules 2 to 4, for every resource in ``named.likely``."""
        if not named.shown:
            return NOT_SHOWN
        if len(named.possible) == 1:
            return SHOWN
        one_resource = len({self.plan.bases[at] for at in named.possible}) == 1
        return INFERRED if one_resource and len(named.likely) == 1 else NOT_SHOWN

    def _argument(self, argument: str, reads: Iterable[Any]) -> None:
        named, equal = self._named(reads, argument)
        certainty = self._certainty(named)
        # Several resources can hold the value that is compared, so only one that does alone is shown by it.
        shown = equal if len(equal) == 1 else set()
        for at in named.likely | shown:
            self._link(at).arguments[argument] = SHOWN if at in shown else certainty

    def _arguments_that_hold_a_name(self) -> None:
        """The links that a known name alone makes, with no reference written."""
        resource = self.plan.resources[self.index]
        for (kind, argument), (named_kind, attribute) in ATTRIBUTES_THAT_NAME_A_RESOURCE.items():
            held = self.plan.shown[self.index].planned.get(argument)
            if resource["type"] != kind or resource["mode"] != _MANAGED or not held:
                continue
            holders = self.plan.by_name.get((named_kind, attribute, held), [])
            for at in holders:
                self._link(at).arguments.setdefault(argument, SHOWN if len(holders) == 1 else NOT_SHOWN)

    def _place(self, place: str, reads: Iterable[Any], by_argument: set[str]) -> None:
        """A place that says a resource needs another, or how many of it there are. Where an argument names an instance
        of the same resource, the place adds no other one. Otherwise a setting that depends on every bucket would be
        linked to every bucket. ``by_argument`` holds the configured address of each resource an argument names."""
        named, _ = self._named(reads, None)
        certainty = self._certainty(named)
        for at in named.possible:
            by_an_argument = self.plan.bases[at] in by_argument
            if (at in self.links and self.links[at].arguments) if by_an_argument else at in named.likely:
                self._add_place(at, place, certainty)

    def _add_place(self, at: int, place: str, certainty: int) -> None:
        places = self._link(at).places
        places[place] = min(certainty, places.get(place, certainty))

    def _link(self, at: int) -> _Links:
        return self.links.setdefault(at, _Links())

    def related(self) -> dict[int, Related]:
        """Per target, how this resource refers to it."""
        types = {self.plan.resources[at]["type"] for at, links in self.links.items() if links.arguments}
        found = {}
        for at, links in self.links.items():
            if at == self.index:
                continue
            # A known name decides, whatever else of this resource refers to the target.
            about_another = self.plan.has_the_name_of_another(self.index, at) or (
                not links.arguments and self.plan.resources[at]["type"] in types
            )
            via = tuple(sorted({*links.arguments, *links.places}))
            found[at] = Related(self.index, links.certainty(), via, about_another, moves_away=False)
        return found

    def moved_from(self, now: Mapping[int, Related]) -> dict[int, Related]:
        """The resources a replaced setting belonged to by its known name before the change. One it still belongs to, as
        the plan shows, is left out. ``now`` holds the links after the change."""
        resource = self.plan.resources[self.index]
        found: dict[int, Related] = {}
        if resource["action"] != _REPLACED or resource["mode"] != _MANAGED:
            return found
        for (kind, argument), (named_kind, attribute) in ATTRIBUTES_THAT_NAME_A_RESOURCE.items():
            held = self.plan.shown[self.index].before.get(argument)
            if resource["type"] != kind or not held:
                continue
            holders = self.plan.by_name.get((named_kind, attribute, held), [])
            certainty = SHOWN if len(holders) == 1 else NOT_SHOWN
            for at in holders:
                stays = now.get(at)
                if stays is None or stays.certainty != SHOWN or argument not in stays.via:
                    found[at] = Related(self.index, certainty, (argument,), names_another=False, moves_away=True)
        return found


def related_by_position(
    resources: Sequence[dict[str, Any]], shown: Sequence[ShownText], configuration: Any
) -> tuple[list[list[Related]], list[dict[str, str]]]:
    """Per resource, by position: the resources that refer to it. Also the references no planned resource answers.

    ``shown`` holds the texts the plan shows of each resource, in the order of ``resources``.
    """
    plan = _Plan(resources, shown)
    found: list[list[Related]] = [[] for _ in resources]
    unresolved: set[tuple[str, str]] = set()
    written = configured_references(configuration, repeated_addresses(plan.steps))
    links_read = 0
    compared = 0
    for index, resource in enumerate(resources):
        if resource["deposed"] is not None:
            continue
        source = _Source(plan, index)
        source.read(written.get(plan.bases[index], []))
        compared += source.compared
        if compared > MAX_COMPARISONS:
            raise InvalidInputError("The plan's resources refer to too many other resources for the CLI to compare.")
        links_read += len(source.unresolved)
        now = source.related()
        for links in (now, source.moved_from(now)):
            links_read += len(links)
            if links_read > MAX_LINKS:
                raise InvalidInputError(f"The plan's resources refer to each other more than {MAX_LINKS} times.")
            for target, related in links.items():
                found[target].append(related)
        unresolved.update((resource["address"], reference) for reference in source.unresolved)
    for links_of_one in found:
        links_of_one.sort(key=lambda each: (str(resources[each.source]["address"]), each.moves_away))
    return found, [{"address": address, "reference": reference} for address, reference in sorted(unresolved)]
