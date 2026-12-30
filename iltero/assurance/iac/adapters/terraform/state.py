"""Read ``terraform show -json`` of a state: what can identify each resource, and which strings are sensitive.

A state holds every attribute of every resource Terraform manages, secrets
included. This adapter takes from it, per managed resource, its address and
provider and — only for a resource type a resolver knows, made by the
provider it trusts — its ARN, kept only when it is an ARN of exactly that
type. For any other resource no value is taken at all: some resources' id
is the value they generate (a random string's id is the string). No identity
is taken from a value Terraform marks sensitive. The reading holds the state
only while a stage runs, and the state is never kept.

A resource must be where its address says: the address is its module's,
then its type and name, then an optional instance key. A data source is
read, not managed, so it gives no identity; any other kind of entry is
refused. A deposed object is an old copy of a resource that a replacement has
not yet removed; it is not the resource, so only its address and key are
taken. A plan given in place of a state is refused.

The reading also lists the strings the state marks sensitive, on any object or
output, data sources and deposed objects included. The list serves only to
hide a copy of one elsewhere, and is never kept.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from iltero_schemas.models.common.size_limits import MAX_RESOURCES
from iltero_schemas.models.iac.tools.terraform import DEPOSED_KEY_PATTERN
from iltero_schemas.redaction.common.apply import sensitive_strings
from iltero_schemas.redaction.common.marks import Mark
from iltero_schemas.redaction.iac.terraform import marks_from_flags

from iltero.assurance.adapters._io import load_json, mapping, usable_version
from iltero.assurance.iac.adapters.terraform.identity import MANAGED, candidates_of, check_address
from iltero.assurance.iac.adapters.terraform.name import TOOL_NAME
from iltero.assurance.iac.adapters.terraform.plan import SENSITIVE
from iltero.assurance.iac.identity.candidates import Found
from iltero.assurance.iac.readings import StateReading
from iltero.assurance.text import is_plain_text
from iltero.core.exceptions import InvalidInputError

# A state of a few thousand resources, with every attribute, is some tens of megabytes.
MAX_STATE_BYTES = 64 * 1024 * 1024
# The state JSON format versions this adapter reads (major version 1).
SUPPORTED_FORMAT_MAJOR = "1"
# A plan rendered by the same command carries these; a state carries none of them.
PLAN_KEYS = ("planned_values", "resource_changes", "configuration")
DATA = "data"
DEPOSED_KEY = re.compile(DEPOSED_KEY_PATTERN)


@dataclass(frozen=True)
class TerraformStateDetail:
    """What only the Terraform reconciliation reads from a state. The names are Terraform's own."""

    # The addresses whose object Terraform marked tainted. An operation on it failed part-way.
    tainted: frozenset[str]
    # Each deposed object: an old copy a replacement set aside and has not deleted yet. We keep its address and key.
    deposed_keys: frozenset[tuple[str, str]]


def _modules(root: dict[str, Any], path: str) -> list[tuple[str, dict[str, Any]]]:
    """Every module with the prefix its resources' addresses start with, without recursion."""
    found: list[tuple[str, dict[str, Any]]] = []
    pending: list[tuple[str, dict[str, Any]]] = [("", root)]
    while pending:
        prefix, module = pending.pop()
        found.append((prefix, module))
        children = module.get("child_modules", [])
        if not isinstance(children, list):
            raise InvalidInputError(f"{path}: The child_modules value is not a list.")
        for child in children:
            child = mapping(child, f"{path}: child_modules[]")
            address = child.get("address")
            if not is_plain_text(address) or not address.startswith(f"{prefix}module."):
                raise InvalidInputError(f"{path}: A module's address is not under its parent module's address.")
            pending.append((f"{address}.", child))
    return found


def _resource(entry: Any, prefix: str, what: str) -> Found | None:
    """The managed resource ``entry`` describes, or ``None`` for a data source."""
    resource = mapping(entry, what)
    mode = resource.get("mode")
    if mode == DATA:
        return None
    if mode != MANAGED:
        raise InvalidInputError(f"{what}: This entry is neither a managed resource nor a data source.")
    address = check_address(resource.get("address"), prefix, resource.get("type"), resource.get("name"), what)
    source = resource.get("provider_name")
    if not is_plain_text(source):
        raise InvalidInputError(f"{what}: The provider_name value is not plain text.")
    values = mapping(resource.get("values", {}), f"{what}.values")
    sensitive = mapping(resource.get("sensitive_values", {}), f"{what}.sensitive_values")
    return Found(address, candidates_of(resource["type"], source, values, sensitive, what))


def _tainted(entry: Any, what: str) -> bool:
    """Whether Terraform marked the object tainted; ``show -json`` writes the key only when it is true."""
    tainted = mapping(entry, what).get("tainted", False)
    if not isinstance(tainted, bool):
        raise InvalidInputError(f"{what}: The tainted value is not true or false.")
    return tainted


def _deposed(entry: Any, what: str) -> str | None:
    """The deposed key of ``entry``, or ``None`` for a resource's current object."""
    key = mapping(entry, what).get("deposed_key")
    if key is not None and not (isinstance(key, str) and DEPOSED_KEY.fullmatch(key)):
        raise InvalidInputError(f"{what}: The deposed_key value is not a key Terraform writes.")
    return key


def _sensitive_in(entry: dict[str, Any]) -> set[str]:
    """Every string ``entry`` marks sensitive, whatever kind of object it is."""
    root = ("values",)
    marks = marks_from_flags(entry.get("sensitive_values"), root, SENSITIVE, declared_sensitive=True)
    return sensitive_strings(entry, marks, [root])


def _sensitive_outputs(outputs: dict[str, Any]) -> set[str]:
    """Every string in an output the state marks sensitive."""
    names = [name for name, output in outputs.items() if isinstance(output, dict) and output.get("sensitive") is True]
    paths = [(name, "value") for name in names]
    return sensitive_strings(outputs, [Mark(path, SENSITIVE, declared_sensitive=True) for path in paths], paths)


def managed_entries(document: dict[str, Any], path: str) -> Iterator[tuple[str, dict[str, Any], str]]:
    """Each managed resource's current object in a state ``state_of`` has read: its address, its entry, and how a
    message names it. Data sources and deposed objects are left out."""
    values = mapping(document.get("values", {}), f"{path}: values")
    for prefix, module in _modules(mapping(values.get("root_module", {}), f"{path}: values.root_module"), path):
        for position, entry in enumerate(module.get("resources", [])):
            what = f"{path}: {prefix}resources[{position}]"
            resource = _resource(entry, prefix, what)
            if resource is not None and _deposed(entry, what) is None:
                yield resource.address, entry, what


def load_state(path: Path) -> StateReading:
    """Read a ``terraform show -json`` state; a file that is not one is an input error naming the file.

    Marker keys are allowed: a tag the user named like one is a value this
    adapter never takes, and must not make the whole state unreadable.
    """
    loaded = load_json(path, max_bytes=MAX_STATE_BYTES, required_keys=("format_version",), markers_allowed=True)
    if any(key in loaded.document for key in PLAN_KEYS):
        raise InvalidInputError(f"{path}: This file is a plan, not a state. Give the output of `terraform show -json`.")
    return state_of(loaded.document, f"{path}", loaded.digest)


def state_of(document: dict[str, Any], path: str, digest: str) -> StateReading:
    """The state in ``document``, as ``terraform show -json`` writes one. ``path`` names it in a message.

    ``digest`` is the digest of the bytes the document was read from: a state file, or a plan that carries a state.
    """
    version = document.get("format_version")
    if not isinstance(version, str) or version.split(".")[0] != SUPPORTED_FORMAT_MAJOR:
        raise InvalidInputError(
            f"{path}: The state format version is not supported. The CLI requires major version "
            f"{SUPPORTED_FORMAT_MAJOR}."
        )
    terraform_version = document.get("terraform_version")
    if terraform_version is not None and not (isinstance(terraform_version, str) and usable_version(terraform_version)):
        raise InvalidInputError(f"{path}: The Terraform version is not plain text.")
    values = mapping(document.get("values", {}), f"{path}: values")
    root = mapping(values.get("root_module", {}), f"{path}: values.root_module")
    by_address: dict[str, Found] = {}
    tainted: set[str] = set()
    deposed_keys: set[tuple[str, str]] = set()
    sensitive = _sensitive_outputs(mapping(values.get("outputs", {}), f"{path}: outputs"))
    for prefix, module in _modules(root, path):
        entries = module.get("resources", [])
        if not isinstance(entries, list):
            raise InvalidInputError(f"{path}: The resources value is not a list.")
        for position, entry in enumerate(entries):
            what = f"{path}: {prefix}resources[{position}]"
            resource = _resource(entry, prefix, what)
            # A data source and a deposed object can hold a secret too, so this comes before either is skipped.
            sensitive |= _sensitive_in(entry)
            if resource is None:
                continue
            key = _deposed(entry, what)
            if key is not None:
                if (resource.address, key) in deposed_keys:
                    raise InvalidInputError(f"{what}: This is a second deposed object with one key.")
                if len(deposed_keys) >= MAX_RESOURCES:
                    raise InvalidInputError(f"{path}: The state holds more than {MAX_RESOURCES} deposed objects.")
                deposed_keys.add((resource.address, key))
                continue
            if resource.address in by_address:
                raise InvalidInputError(f"{what}: This is a second resource at one address.")
            if len(by_address) >= MAX_RESOURCES:
                raise InvalidInputError(f"{path}: The state holds more than {MAX_RESOURCES} managed resources.")
            by_address[resource.address] = resource
            if _tainted(entry, what):
                tainted.add(resource.address)
    return StateReading(
        tool=TOOL_NAME,
        tool_version=terraform_version,
        resources=tuple(by_address[address] for address in sorted(by_address)),
        detail=TerraformStateDetail(tainted=frozenset(tainted), deposed_keys=frozenset(deposed_keys)),
        source_digest=digest,
        sensitive_values=tuple(sorted(sensitive)),
        document=document,
    )
