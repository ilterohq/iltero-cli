"""Whether a drifted resource differs only because its tags were not set and now read as empty.

Terraform's AWS provider writes ``null`` for the tags of a new resource that was given none. When it reads the resource
back, it writes ``{}``. A refresh-only plan then lists the resource as updated, although it has no tags in either
case. The record lists such a resource apart, and the drift check does not count it.

Everything else about the resource must have been compared and found equal. When something else differs, is unknown or
is redacted, or the entry holds a key this rule does not know, the resource counts as changed.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import Any, Final

from iltero_schemas.redaction.common.planted_markers import MARKER_KEYS

from iltero.assurance.iac.adapters.terraform.clouds import CLOUD_PROVIDERS

# The attribute that holds a resource's own tags, by the cloud whose provider reads unset tags back as empty.
_TAGS_KEYS: Final[Mapping[str, str]] = {"aws": "tags"}
# What an entry says about where the resource is. ``previous_address`` and ``deposed`` say more, so they are not here.
_ENTRY_KEYS: Final = frozenset(
    {"address", "module_address", "mode", "type", "name", "index", "provider_name", "change"}
)
# What a change may say. The rule compares every one of them.
_CHANGE_KEYS: Final = frozenset(
    {
        "actions",
        "before",
        "after",
        "after_unknown",
        "before_sensitive",
        "after_sensitive",
        "before_identity",
        "after_identity",
    }
)


def differs_only_by_empty_tags(entry: Mapping[str, Any]) -> bool:
    """Whether ``entry``, an updated resource of ``resource_drift``, differs only by tags that now read as empty."""
    tags = _TAGS_KEYS.get(CLOUD_PROVIDERS.get(str(entry.get("provider_name")), ""))
    change = entry.get("change")
    if tags is None or not isinstance(change, dict) or not set(entry) <= _ENTRY_KEYS or not set(change) <= _CHANGE_KEYS:
        return False
    before, after = change.get("before"), change.get("after")
    if not isinstance(before, dict) or not isinstance(after, dict):
        return False
    if tags not in before or before[tags] is not None or after.get(tags) != {}:
        return False
    return (
        _same(before | {tags: None}, after | {tags: None})
        and _same(change.get("before_identity"), change.get("after_identity"))
        and not _marked(change.get("after_unknown"))
        and _marked(change.get("before_sensitive")) == _marked(change.get("after_sensitive"))
        and not _holds_a_marker(before)
        and not _holds_a_marker(after)
    )


def _same(one: Any, other: Any) -> bool:
    """Whether two JSON values are equal and of the same type at every level: ``1`` is neither ``true`` nor ``1.0``."""
    if type(one) is not type(other):
        return False
    if isinstance(one, dict):
        return one.keys() == other.keys() and all(_same(value, other[key]) for key, value in one.items())
    if isinstance(one, list):
        return len(one) == len(other) and all(_same(left, right) for left, right in zip(one, other, strict=True))
    return bool(one == other)


def _marked(marks: Any) -> set[tuple[str | int, ...]]:
    """Where ``marks`` says ``true``. Terraform marks the unknown or sensitive parts of a value this way."""
    return set(_true_paths(marks, ()))


def _true_paths(marks: Any, path: tuple[str | int, ...]) -> Iterator[tuple[str | int, ...]]:
    if isinstance(marks, dict):
        for key, value in marks.items():
            yield from _true_paths(value, (*path, key))
    elif isinstance(marks, list):
        for position, value in enumerate(marks):
            yield from _true_paths(value, (*path, position))
    elif marks is not None and marks is not False:
        yield path


def _holds_a_marker(value: Any) -> bool:
    """Whether redaction hid a value anywhere in ``value``, so that it could not be compared."""
    if isinstance(value, dict):
        return bool(MARKER_KEYS & value.keys()) or any(_holds_a_marker(item) for item in value.values())
    return isinstance(value, list) and any(_holds_a_marker(item) for item in value)
