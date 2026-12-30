"""What Terraform says identifies a resource: the one rule both the state and the plan are read by.

A resource's identity candidates come from its values: the state's, for what
the apply left, or the applied plan's ``before`` values, for an object the
plan means to remove. Either way the same rules apply:

- A resource must sit where its address says: its module's address, then its
  type and name, then an optional instance key.
- This module turns Terraform's words into neutral ones: which cloud's own
  provider manages the resource (``clouds``), its category from the contract's
  table, and the identifier that provider writes. The cloud resolvers decide
  what identifies the resource from those alone.
"""

from __future__ import annotations

import re
from typing import Any

from iltero_schemas.categories import category_of
from iltero_schemas.models.common.size_limits import MAX_RESOURCES
from iltero_schemas.models.iac.tools.terraform import provider_short_name

from iltero.assurance.adapters._io import mapping
from iltero.assurance.iac.adapters.terraform.clouds import CLOUD_PROVIDERS, IDENTIFIER_KEYS, TYPES_NOT_CAPTURED
from iltero.assurance.iac.adapters.terraform.name import TOOL_NAME
from iltero.assurance.iac.identity.candidates import LEAVING_ACTIONS, IdentityCandidates, PlannedDeparture
from iltero.assurance.iac.identity.resolver import ToolResource
from iltero.assurance.iac.identity.resolvers import identity_candidates
from iltero.assurance.iac.readings import PlanReading
from iltero.assurance.text import is_plain_text
from iltero.core.exceptions import InvalidInputError

MANAGED = "managed"
# What may follow a resource's type and name in its address: nothing, a count index, or a for_each key.
_INSTANCE_KEY = re.compile(r'(\[(0|[1-9][0-9]*|"([^"\\]|\\.)*")\])?')


def check_address(address: Any, prefix: str, resource_type: Any, name: Any, what: str) -> str:
    """The address, when it is ``prefix``, then the type and name, then an optional key; refused otherwise."""
    if not (is_plain_text(address) and is_plain_text(resource_type) and is_plain_text(name)):
        raise InvalidInputError(f"{what}: The resource address, type or name is missing or not valid.")
    base = f"{prefix}{resource_type}.{name}"
    if not address.startswith(base) or not _INSTANCE_KEY.fullmatch(address[len(base) :]):
        raise InvalidInputError(f"{what}: The address does not match its module, type and name.")
    return address


def _marked_strings(values: Any, marking: Any, what: str) -> frozenset[str]:
    """Every string Terraform marks sensitive in ``values``; a marking of a shape it never writes is refused."""
    found: set[str] = set()
    stack = [(values, marking)]
    while stack:
        value, mark = stack.pop()
        if mark is True:
            found.update(_strings(value))
        elif isinstance(mark, dict) and isinstance(value, dict):
            stack.extend((value.get(key), inner) for key, inner in mark.items())
        elif isinstance(mark, list) and isinstance(value, list):
            stack.extend(zip(value, mark, strict=False))
        elif not (mark is False or mark is None or isinstance(mark, dict | list)):
            raise InvalidInputError(f"{what}: Terraform does not write a sensitive marking with this structure.")
    return frozenset(found)


def _strings(value: Any) -> list[str]:
    stack, found = [value], []
    while stack:
        node = stack.pop()
        if isinstance(node, str) and node:
            found.append(node)
        elif isinstance(node, dict):
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return found


def candidates_of(
    resource_type: str, provider_name: str, values: dict[str, Any], sensitive: dict[str, Any] | bool, what: str
) -> IdentityCandidates:
    """The candidates a resource's values give, under Terraform's sensitive marking of them.

    The marking is read for every resource, so a marking of a shape Terraform
    never writes is refused whatever the resource's provider, type or values.
    """
    marked = _marked_strings(values, sensitive, what)
    cloud = CLOUD_PROVIDERS.get(provider_name)
    short = provider_short_name(provider_name)
    category = (
        None if short is None or resource_type in TYPES_NOT_CAPTURED else category_of(TOOL_NAME, short, resource_type)
    )
    key = None if cloud is None else IDENTIFIER_KEYS.get(cloud)
    identifier = None if key is None else values.get(key)
    return identity_candidates(ToolResource(provider_name, cloud, short, category, identifier, marked))


def planned_departures(plan: PlanReading) -> tuple[PlannedDeparture, ...]:
    """Every current object the applied plan means to take out of the state; a deposed copy is counted elsewhere.

    Whether each did leave is for the apply's outcome to say. A resource is
    held to the same rules the state is read by.
    """
    departures: dict[str, PlannedDeparture] = {}
    changes = plan.document.get("resource_changes") or []
    for position, (entry, resource) in enumerate(zip(changes, plan.observation["resources"], strict=True)):
        if resource["action"] not in LEAVING_ACTIONS:
            continue
        what = f"resource_changes[{position}]"
        if resource["mode"] != MANAGED:
            raise InvalidInputError(f"{what}: This change removes something other than a managed resource.")
        if resource["deposed"] is not None:
            continue
        module = resource["module"]
        prefix = f"{module}." if module else ""
        address = check_address(resource["address"], prefix, resource["type"], resource["name"], what)
        if not is_plain_text(resource["provider"]):
            raise InvalidInputError(f"{what}: The provider_name value is not plain text.")
        if address in departures:
            raise InvalidInputError(f"{what}: This is a second change that removes one resource.")
        if len(departures) >= MAX_RESOURCES:
            raise InvalidInputError(f"{what}: The plan removes more than {MAX_RESOURCES} resources.")
        change = entry["change"]
        before = mapping(change.get("before"), f"{what}.change.before")
        marking = change.get("before_sensitive")
        if not isinstance(marking, bool | dict):
            raise InvalidInputError(
                f"{what}.change.before_sensitive: This is not a sensitive marking that Terraform writes."
            )
        found = candidates_of(resource["type"], resource["provider"], before, marking, what)
        departures[address] = PlannedDeparture(address, found)
    return tuple(departures[address] for address in sorted(departures))
