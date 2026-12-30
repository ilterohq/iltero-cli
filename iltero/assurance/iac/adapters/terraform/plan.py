"""Read ``terraform show -json`` output into the shape assertions are written against.

The plan lists every resource change with the values before and after, and
says for each value whether Terraform considers it sensitive and whether it
is only known after apply. This adapter keeps exactly that — one entry per
resource with its action, ``before`` and ``after`` — and adds ``related``:
the other resources in the plan that refer to this one, taken from the
configuration's references, so an assertion about a bucket can look at the
access block that configures it. Sensitivity and unknown flags become marks
for redaction, over the normalized plan and over the raw document alike;
nothing is hidden here.

A plan that Terraform reports as errored is refused. A plan that is not
complete (``-target``) or not applyable is read, and says so, for the
record to treat as a coverage gap.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from iltero_schemas.canonical import CanonicalizationError, canonical_bytes
from iltero_schemas.models.common.redaction import SensitiveMarkReason
from iltero_schemas.models.common.size_limits import ADDRESS_MAX_LENGTH
from iltero_schemas.models.iac.deployment import Operation
from iltero_schemas.models.iac.markers import ReferencedResourceNotShown
from iltero_schemas.models.iac.tools.terraform_argument_references import (
    ConfiguredReferences,
    arguments_that_refer_to_a_resource,
)
from iltero_schemas.models.iac.tools.terraform_arguments import arguments_left_out, configured_arguments
from iltero_schemas.redaction.common.apply import sensitive_strings
from iltero_schemas.redaction.common.marks import Mark, Reading
from iltero_schemas.redaction.common.paths import TreePath
from iltero_schemas.redaction.common.shown_settings import shown_settings_in
from iltero_schemas.redaction.iac.terraform import (
    CONFIGURATION_VALUE,
    check_message_paths,
    marks_from_flags,
    plan_reading,
)

from iltero.assurance.adapters._io import load_json
from iltero.assurance.iac.adapters.terraform.instances import is_instance_address
from iltero.assurance.iac.adapters.terraform.matches import (
    INFERRED,
    NOT_SHOWN,
    SHOWN,
    Related,
    ShownText,
    related_by_position,
)
from iltero.assurance.iac.adapters.terraform.name import TOOL_NAME
from iltero.assurance.iac.readings import CONFIGURES, INFERRED_MATCH, PlanReading
from iltero.core.exceptions import InvalidInputError

# A plan of a few thousand resources is a few megabytes.
MAX_PLAN_BYTES = 32 * 1024 * 1024
# Embedded copies of related resources may add at most this many times the
# plan's own size to the facts; past it, an entry names the resource without
# its values and the record says how many were left out.
EMBED_BUDGET_FACTOR = 2
# The plan JSON format versions this adapter reads (major version 1).
SUPPORTED_FORMAT_MAJOR = "1"
# Every plan carries these; a state file rendered with the same command carries none of them.
REQUIRED_KEYS = ("format_version", "planned_values", "configuration")
# Terraform's action lists, as one word each.
_ACTIONS = {
    ("create",): "create",
    ("update",): "update",
    ("delete",): "delete",
    ("delete", "create"): "replace",
    ("create", "delete"): "replace",
    ("read",): "read",
    ("no-op",): "no-op",
    ("forget",): "forget",
    ("create", "forget"): "replace",
}
# The operations each of Terraform's action lists runs on the resource. Terraform plans a
# replacement that only forgets its old object (``create`` then ``forget``) as a replace, and
# its apply log says ``replace`` for both kinds, so this is the one place the difference is known.
_OPERATIONS: dict[tuple[str, ...], tuple[Operation, ...]] = {
    ("create",): ("create",),
    ("update",): ("update",),
    ("delete",): ("delete",),
    ("delete", "create"): ("create", "delete"),
    ("create", "delete"): ("create", "delete"),
    ("read",): (),
    ("no-op",): (),
    ("forget",): (),
    ("create", "forget"): ("create",),
}
# How another resource relates to the one it refers to, besides ``CONFIGURES``.
TARGETS = "targets"
# The fields of a resource entry that an embedded copy carries.
_EMBEDDED = ("address", "type", "action", "before", "after")
# How certain a link is, in the contract's words for Terraform.
_MATCHES: dict[int, Any] = {
    SHOWN: "instance",
    INFERRED: INFERRED_MATCH,
    NOT_SHOWN: ReferencedResourceNotShown.model_validate(
        {"__unknown": True, "reason": "referenced_resource_not_shown"}
    ).model_dump(mode="json", by_alias=True),
}
# The reason a mark gives for a value Terraform itself flagged sensitive.
SENSITIVE: SensitiveMarkReason = "declared_sensitive"


def _action(actions: Any, position: int) -> str:
    if not isinstance(actions, list) or not all(isinstance(a, str) for a in actions) or tuple(actions) not in _ACTIONS:
        raise InvalidInputError(f"resource_changes[{position}]: The CLI does not recognize these change actions.")
    return _ACTIONS[tuple(actions)]


# Fields of a resource change that name it: each a string, or absent.
_NAMING = ("module_address", "mode", "type", "name", "provider_name", "deposed", "previous_address")


def _text(entry: dict[str, Any], key: str, position: int) -> str | None:
    value = entry.get(key)
    if value is not None and not isinstance(value, str):
        raise InvalidInputError(f"resource_changes[{position}].{key}: This value is not a string.")
    return value


def _change(entry: Any, position: int) -> dict[str, Any]:
    if (
        not isinstance(entry, dict)
        or not isinstance(entry.get("change"), dict)
        or not isinstance(entry.get("address"), str)
    ):
        raise InvalidInputError(f"resource_changes[{position}]: This is not a resource change.")
    change = entry["change"]
    named = {key: _text(entry, key, position) for key in _NAMING}
    # The length is checked before the address is read.
    if max(len(entry["address"]), len(named["module_address"] or "")) > ADDRESS_MAX_LENGTH:
        raise InvalidInputError(
            f"resource_changes[{position}]: An address is longer than {ADDRESS_MAX_LENGTH} characters."
        )
    if not is_instance_address(entry["address"]):
        raise InvalidInputError(f"resource_changes[{position}].address: This is not a resource address.")
    return {
        "address": entry["address"],
        "module": named["module_address"],
        "mode": named["mode"],
        "type": named["type"],
        "name": named["name"],
        "provider": named["provider_name"],
        "deposed": named["deposed"],
        "action": _action(change.get("actions"), position),
        "before": change.get("before"),
        "after": change.get("after"),
        # What only Terraform says about the resource, in the contract's shape for it.
        "tool_data": {
            "tool": TOOL_NAME,
            "provider_source": named["provider_name"],
            "action_reason": entry.get("action_reason"),
            "previous_address": named["previous_address"],
            "importing": change.get("importing"),
            "replace_paths": change.get("replace_paths"),
        },
    }


def _add_unknown_arguments(document: dict[str, Any], resources: list[dict[str, Any]]) -> None:
    """Add to each resource what the code shows of its arguments that the plan does not know yet: those it leaves out,
    and those that refer to one other resource. Both are read from the plan as Terraform wrote it."""
    given, references = configured_arguments(document), ConfiguredReferences(document)
    for entry, resource in zip(document.get("resource_changes") or [], resources, strict=True):
        resource["tool_data"] |= {
            "arguments_left_out": arguments_left_out(entry, given),
            "arguments_that_refer_to_a_resource": arguments_that_refer_to_a_resource(entry, references),
        }


def _shown(values: Any, *flags: Any) -> dict[str, str]:
    """The texts among a resource's own arguments, without any that one of ``flags`` names."""
    if not isinstance(values, dict) or any(flag is True for flag in flags):
        return {}
    flagged = {key for flag in flags if isinstance(flag, dict) for key, value in flag.items() if value}
    return {key: value for key, value in values.items() if isinstance(value, str) and key not in flagged}


def _shown_text(change: dict[str, Any]) -> ShownText:
    before = _shown(change.get("before"), change.get("before_sensitive"))
    if change.get("after") is None:
        return ShownText(planned=before, before=before, unknown=frozenset())
    flags = change.get("after_unknown")
    unknown = [key for key, flag in flags.items() if flag is True] if isinstance(flags, dict) else []
    planned = _shown(change["after"], change.get("after_sensitive"), flags)
    return ShownText(planned=planned, before=before, unknown=frozenset(unknown))


def _relation(source_type: Any, target_type: Any, names_another: bool) -> str:
    """A resource whose type extends the target's type name configures it, unless its arguments show that it configures
    another. Anything else targets it."""
    extends = (
        isinstance(source_type, str) and isinstance(target_type, str) and source_type.startswith(f"{target_type}_")
    )
    return CONFIGURES if extends and not names_another else TARGETS


def _copy(source: dict[str, Any], related: Related) -> dict[str, Any]:
    """The values of ``source`` as an entry carries them. A setting that moves to another resource leaves nothing."""
    copy = {key: source[key] for key in _EMBEDDED}
    return {**copy, "after": None} if related.moves_away else copy


def _embed(source: dict[str, Any], target: dict[str, Any], related: Related, copied: bool) -> dict[str, Any]:
    return {
        "address": source["address"],
        "type": source["type"],
        "relation": _relation(source["type"], target["type"], related.names_another),
        "via": list(related.via),
        "resource": _copy(source, related) if copied else None,
        "tool_data": {"tool": TOOL_NAME, "match": _MATCHES[related.certainty]},
    }


def _embed_all(resources: list[dict[str, Any]], related: list[list[Related]], budget: int) -> int:
    """Attach the related entries, copying values while the budget lasts; returns how many copies were left out. The
    most certain links get their copies first, so many uncertain ones never take the values a sure check reads."""
    cost = [len(json.dumps([r["before"], r["after"]], separators=(",", ":"))) for r in resources]
    copied: set[tuple[int, int]] = set()
    links = [(each, index, at) for index, entries in enumerate(related) for at, each in enumerate(entries)]
    for each, index, at in sorted(links, key=lambda link: link[0].certainty):
        if cost[each.source] <= budget:
            budget -= cost[each.source]
            copied.add((index, at))
    for index, resource in enumerate(resources):
        resource["related"] = [
            _embed(resources[each.source], resource, each, (index, at) in copied)
            for at, each in enumerate(related[index])
        ]
    return len(links) - len(copied)


def _before_marks(change: dict[str, Any], prefix: TreePath) -> list[Mark]:
    return marks_from_flags(change.get("before_sensitive"), (*prefix, "before"), SENSITIVE, declared_sensitive=True)


def _shown_settings_of(resource: dict[str, Any], prefix: TreePath) -> dict[TreePath, str]:
    """The settings of the resource at ``prefix`` whose value is shown, before and after the change."""
    return {
        path: resource_type
        for side in ("before", "after")
        for path, resource_type in shown_settings_in(resource["type"], resource[side], (*prefix, side)).items()
    }


def _flag_marks(change: dict[str, Any], prefix: TreePath) -> list[Mark]:
    """The marks a change's own flags put on its ``before`` and ``after``."""
    return (
        _before_marks(change, prefix)
        + marks_from_flags(change.get("after_sensitive"), (*prefix, "after"), SENSITIVE, declared_sensitive=True)
        + marks_from_flags(
            change.get("after_unknown"), (*prefix, "after"), "known_after_deploy", declared_sensitive=False
        )
    )


def _resource_reading(
    changes: list[dict[str, Any]],
    resources: list[dict[str, Any]],
    related: list[list[Related]],
) -> Reading:
    """Marks, value anchors and shown settings over the observation: each resource's, and again under every embedded
    copy.

    The identity an import names is an anchor too, so the paths a project hides or exempts apply there as in the kept
    plan.
    """
    marks: list[Mark] = []
    anchors: list[TreePath] = []
    shown: dict[TreePath, str] = {}
    for index, entry in enumerate(changes):
        prefix: TreePath = ("resources", index)
        marks.extend(_flag_marks(entry["change"], prefix))
        anchors.extend([(*prefix, "before"), (*prefix, "after"), (*prefix, "tool_data", "importing", "identity")])
        shown.update(_shown_settings_of(resources[index], prefix))
        for position, each in enumerate(related[index]):
            carried = resources[index]["related"][position]["resource"]
            if carried is None:
                continue
            copy: TreePath = (*prefix, "related", position, "resource")
            change = changes[each.source]["change"]
            # The values after the change are not carried for a setting that moves to another resource.
            marks.extend(_before_marks(change, copy) if each.moves_away else _flag_marks(change, copy))
            anchors.extend([(*copy, "before"), (*copy, "after")])
            shown.update(_shown_settings_of(carried, copy))
    return Reading(marks, anchors, [], shown)


def load_plan(path: Path) -> PlanReading:
    """Read a ``terraform show -json`` file; a malformed or errored plan is an input error naming the file."""
    loaded = load_json(path, max_bytes=MAX_PLAN_BYTES, required_keys=REQUIRED_KEYS)
    document = loaded.document
    version = document["format_version"]
    if not isinstance(version, str) or version.split(".")[0] != SUPPORTED_FORMAT_MAJOR:
        raise InvalidInputError(
            f"{path}: The plan format version is not supported. The CLI requires major version "
            f"{SUPPORTED_FORMAT_MAJOR}."
        )
    if document.get("errored") is True:
        raise InvalidInputError(f"{path}: Terraform reported this plan as errored.")
    tool_version = document.get("terraform_version")
    if not isinstance(tool_version, str | None):
        raise InvalidInputError(f"{path}: The terraform_version value is not a string.")
    for flag in ("complete", "applyable"):
        if not isinstance(document.get(flag), bool | None):
            raise InvalidInputError(f"{path}: The {flag} value is not a boolean.")
    changes = document.get("resource_changes")
    if changes is None:
        changes = []
    if not isinstance(changes, list):
        raise InvalidInputError(f"{path}: The resource_changes value must be a list.")
    checks = document.get("checks")
    if checks is None:
        checks = []
    if not isinstance(checks, list):
        raise InvalidInputError(f"{path}: The checks value must be a list.")
    try:
        resources = [_change(entry, position) for position, entry in enumerate(changes)]
    except InvalidInputError as exc:
        raise InvalidInputError(f"{path}: {exc.message}") from None
    shown = [_shown_text(entry["change"]) for entry in changes]
    try:
        related, unresolved = related_by_position(resources, shown, document["configuration"])
    except RecursionError:
        raise InvalidInputError(
            f"{path}: The configuration passes values through too many modules for the CLI to follow."
        ) from None
    except InvalidInputError as exc:
        raise InvalidInputError(f"{path}: {exc.message}") from None
    _add_unknown_arguments(document, resources)
    omitted = _embed_all(resources, related, EMBED_BUDGET_FACTOR * path.stat().st_size)
    observation = {
        "format_version": version,
        "tool_version": tool_version,
        "complete": document.get("complete"),
        "applyable": document.get("applyable"),
        "resources": resources,
        "unresolved_references": unresolved,
        "related_copies_omitted": omitted,
        "deferred_changes": len(document.get("deferred_changes") or []),
        "terraform_checks": checks,
    }
    reading = _resource_reading(changes, resources, related)
    # The text of a failed check can repeat a fixed value from the configuration, so it is hidden as in the plan itself.
    reading.marks.extend(
        Mark(path, CONFIGURATION_VALUE, declared_sensitive=False)
        for path in check_message_paths(checks, ("terraform_checks",))
    )
    document_reading = plan_reading(document)
    # The plan is named by a digest of its canonical form, so a value with none is refused here, naming the file.
    try:
        canonical_bytes(document)
    except CanonicalizationError as exc:
        raise InvalidInputError(f"{path}: A value has no canonical form ({type(exc).__name__}).") from exc
    return PlanReading(
        tool=TOOL_NAME,
        tool_version=tool_version,
        observation=observation,
        marks=tuple(reading.marks),
        anchors=tuple(reading.anchors),
        shown_settings=reading.shown_settings,
        document=document,
        document_marks=tuple(document_reading.marks),
        document_anchors=tuple(document_reading.anchors),
        document_names=tuple(document_reading.names),
        document_shown_settings=document_reading.shown_settings,
        sensitive_values=tuple(sorted(sensitive_strings(document, document_reading.marks, document_reading.anchors))),
        source_digest=loaded.digest,
        operations=tuple(_OPERATIONS[tuple(entry["change"]["actions"])] for entry in changes),
    )
