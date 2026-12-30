"""Why a check did not pass, in sentences a person reads.

A failed check records what it observed: for each comparison, the path it
read, the value it found and the value it needed. When the assertion asks
only that every part holds, each comparison that came out false is a reason
it failed, and this module words it, such as "backup_retention_period is 3.
It must be at least 7." Under a negation or an "any of", a false comparison
is not necessarily a reason, so such a check shows the reason its policy
gave instead, as does a policy written by hand.

A check that could not be decided carries a reason code. Each code has one
sentence here, and a test holds the list to the contract's codes.

The values come from the record, which is already redacted. A value
redaction hid reads as hidden, and a value that is not known says why. The
policy runtime records a long text, a long list or an object by its shape,
and a sentence says so in words. A value too long to show is described by
its length, never cut short: part of a secret that the CI system masks whole
would not be masked.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, Final

from iltero_schemas.redaction.common.apply import REDACTED_KEY, UNKNOWN_KEY

from iltero.assurance.car.report import display

# The longest value a sentence shows. A longer one is described by its length.
MAX_VALUE_CHARS = 60
# The most comparisons one check lists. A check rarely fails on more, and the rest are in the record.
MAX_COMPARISONS = 3
# A resource's own attributes are named without this prefix, as its author writes them in the IaC tool.
OWN_ATTRIBUTES = "resource.after."
FALSE = "false"
ASSERT = "assert"
EXISTS = "exists"
# How the policy runtime records a value it does not copy, and how a reference operand names its path.
SHAPE = "type"
REFERENCE = "ref"

# What each comparison requires, worded after "It must ...".
_REQUIRES = {
    "equal": "be {expected}",
    "not_equal": "not be {expected}",
    "greater_than": "be more than {expected}",
    "greater_than_or_equal": "be at least {expected}",
    "less_than": "be less than {expected}",
    "less_than_or_equal": "be at most {expected}",
    "in": "be one of {expected}",
    "not_in": "not be one of {expected}",
    "contains": "contain {expected}",
}


# How a failure reason in the rule's own words starts, when the CLI does not word the rule's comparisons itself, so
# a reader does not take it for the CLI's own sentence.
RULE_REASON = "The rule's own reason: "


def stage_word(stage: str) -> str:
    """A stage's name as a sentence says it, such as "post-verify". The ``--stage`` option takes "post_verify"."""
    return stage.replace("_", "-")


# What a sentence calls a change of each activity. A test holds the list to the contract's activities.
_CHANGE_WORDS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "iac_change": "an infrastructure change",
        "iac_runtime_check": "a runtime check",
        "image_build": "an image build",
        "image_deploy": "an image deployment",
        "external_image_scan": "an image scan",
    }
)


def change_words(activity: str) -> str:
    """A change of ``activity`` as a sentence says it, such as "an image build". The activity's name in a record is
    "image_build"."""
    return _CHANGE_WORDS[activity]


def sentence(text: str) -> str:
    """Return ``text`` with a capital first letter and one full stop at the end."""
    text = text.rstrip(".")
    return f"{text[:1].upper()}{text[1:]}."


def inferred_sentence(count: int) -> str:
    """What a reader of a result is told when settings were paired with a resource by index or key."""
    paired = plural(count, "setting was", "settings were")
    return f"{paired} paired with a resource by index or key, which can be wrong. The full report says more."


def plural(count: int, one: str, many: str) -> str:
    """``count`` with the word that fits it: "1 item", "2 items"."""
    return f"{count} {one if count == 1 else many}"


def every_part_must_hold(ast: dict[str, Any]) -> bool:
    """Whether an assertion's check asks only that every part holds: no negation and no "any of".

    Only then is each comparison that came out false a reason the check failed.
    """
    stack: list[Any] = [ast.get(ASSERT)]
    while stack:
        node = stack.pop()
        if not isinstance(node, dict) or len(node) != 1:
            return False
        ((key, inner),) = node.items()
        if key == "all" and isinstance(inner, list):
            stack.extend(inner)
        elif key not in ("predicate", EXISTS):
            return False
    return True


def _markers(value: Any) -> set[str]:
    """Which markers a list holds at any depth: a value redaction hid, a value not known, or both."""
    found: set[str] = set()
    stack = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            found.update(key for key in (REDACTED_KEY, UNKNOWN_KEY) if key in node)
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return found


def _shape(value: dict[str, Any]) -> str:
    """A value the runtime recorded by its shape, in words."""
    kind = value.get(SHAPE)
    if kind == "string" and isinstance(value.get("length"), int):
        return f"text of {plural(value['length'], 'character', 'characters')}"
    if kind == "array" and isinstance(value.get("count"), int):
        return f"a list of {plural(value['count'], 'item', 'items')}"
    return "an object" if kind == "object" else "a value"


def _value(value: Any) -> str:
    """A value as a sentence shows it: hidden, not known, its shape, its JSON, or its length when too long."""
    if isinstance(value, dict):
        if REDACTED_KEY in value:
            return "hidden"
        if UNKNOWN_KEY in value:
            return "not known"
        return _shape(value)
    markers = _markers(value)
    if REDACTED_KEY in markers:
        return "partly hidden"
    if markers:
        return "partly not known"
    text = json.dumps(value, ensure_ascii=False, separators=(", ", ": "))
    return text if len(text) <= MAX_VALUE_CHARS else f"a value of {plural(len(text), 'character', 'characters')}"


def _path(path: str) -> str:
    return path.removeprefix(OWN_ATTRIBUTES)


def _expected(observed: dict[str, Any]) -> str:
    """What the comparison needed: a value, or the value another path held."""
    expected = observed.get("expected")
    if isinstance(expected, dict) and isinstance(expected.get(REFERENCE), str):
        named = f"the value of {_path(expected[REFERENCE])}"
        resolved = observed.get("resolved")
        return named if resolved is None else f"{named}, {_value(resolved)}"
    return _value(expected)


def _items(actual: Any) -> int | None:
    """How many items a collection held, as the runtime recorded it: the list itself, or its count."""
    if isinstance(actual, list):
        return len(actual)
    if isinstance(actual, dict) and isinstance(actual.get("count"), int):
        return int(actual["count"])
    return None


def _collection(path: str, actual: Any) -> str:
    count = _items(actual)
    if count is None:
        return f"Nothing in {path} meets the assertion."
    if count == 0:
        return f"{path} is empty."
    if count == 1:
        return f"The one item in {path} does not meet the assertion."
    return f"None of the {count} items in {path} meets the assertion."


def _comparison(observed: dict[str, Any]) -> str | None:
    """One false comparison as a sentence, or ``None`` when it names no path or an operator not worded here."""
    if not isinstance(observed.get("path"), str):
        return None
    path, op = _path(observed["path"]), observed.get("op")
    if op == EXISTS:
        return _collection(path, observed.get("actual"))
    requires = _REQUIRES.get(str(op))
    if requires is None:
        return None
    actual = observed.get("actual")
    found = f"{path} is not set." if actual is None else f"{path} is {_value(actual)}."
    if isinstance(actual, dict) and UNKNOWN_KEY in actual and isinstance(actual.get("reason"), str):
        found += " " + reason_sentence(actual["reason"])
    return f"{found} It must {requires.format(expected=_expected(observed))}."


def _comparisons(evaluation: dict[str, Any]) -> tuple[str, ...]:
    observations = evaluation.get("observations") or {}
    predicates = observations.get("predicates") or []
    false = [p for p in predicates if isinstance(p, dict) and p.get("clause") == ASSERT and p.get("status") == FALSE]
    lines = [line for line in (_comparison(p) for p in false[:MAX_COMPARISONS]) if line is not None]
    more = len(false) - MAX_COMPARISONS
    if lines and more > 0:
        lines.append(f"{plural(more, 'more comparison is', 'more comparisons are')} in the record.")
    return tuple(lines)


def failure_lines(evaluation: dict[str, Any], *, word_comparisons: bool) -> tuple[str, ...]:
    """Why a failed check failed: its false comparisons when they are the reason, or else the policy's reason."""
    lines = _comparisons(evaluation) if word_comparisons else ()
    if lines:
        return lines
    reason = evaluation.get("policy_reason")
    return (f"{RULE_REASON}{reason}",) if reason else ()


def reason_sentence(code: str) -> str:
    """The contract's sentence for a reason a check ended as it did; a code the contract does not word is named."""
    sentence = display.reason_sentence(code)
    return f"Reason: {code}." if sentence is None else sentence
