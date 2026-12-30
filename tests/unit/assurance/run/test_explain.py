"""Why a check did not pass, worded from what it observed, with one sentence for each reason it could not decide."""

from __future__ import annotations

from typing import Any

import pytest
from iltero_schemas.change_types import ACTIVITIES
from iltero_schemas.display import DISPLAY_WORDS
from iltero_schemas.models.common.event_reasons import STATUS_REASONS

from iltero.assurance.run.explain import (
    MAX_COMPARISONS,
    MAX_VALUE_CHARS,
    RULE_REASON,
    change_words,
    every_part_must_hold,
    failure_lines,
    reason_sentence,
    sentence,
    stage_word,
)


def _false(op: str, actual: Any, expected: Any, path: str = "resource.after.size") -> dict[str, Any]:
    return {"clause": "assert", "status": "false", "op": op, "path": path, "actual": actual, "expected": expected}


def _evaluation(*predicates: dict[str, Any], reason: str | None = "assert: false") -> dict[str, Any]:
    return {"observations": {"predicates": list(predicates)}, "policy_reason": reason}


def _lines(evaluation: dict[str, Any]) -> tuple[str, ...]:
    return failure_lines(evaluation, word_comparisons=True)


@pytest.mark.parametrize(
    ("op", "requires"),
    [
        ("equal", "It must be 7."),
        ("not_equal", "It must not be 7."),
        ("greater_than", "It must be more than 7."),
        ("greater_than_or_equal", "It must be at least 7."),
        ("less_than", "It must be less than 7."),
        ("less_than_or_equal", "It must be at most 7."),
        ("in", "It must be one of 7."),
        ("not_in", "It must not be one of 7."),
        ("contains", "It must contain 7."),
    ],
)
def test_each_comparison_says_what_was_found_and_what_is_required(op: str, requires: str) -> None:
    assert _lines(_evaluation(_false(op, 3, 7))) == (f"size is 3. {requires}",)


def test_a_path_outside_the_resource_keeps_its_full_name() -> None:
    (line,) = _lines(_evaluation(_false("equal", None, True, path="context.environment.production")))
    assert line == "context.environment.production is not set. It must be true."


@pytest.mark.parametrize(
    ("actual", "line"),
    [
        # The runtime records a short list of scalars as itself, and a longer one by its count.
        ([], "resource.related is empty."),
        (["a"], "The one item in resource.related does not meet the assertion."),
        ({"count": 7, "type": "array"}, "None of the 7 items in resource.related meets the assertion."),
        (None, "Nothing in resource.related meets the assertion."),
    ],
)
def test_a_collection_with_no_matching_item_says_how_many_it_held(actual: Any, line: str) -> None:
    assert _lines(_evaluation(_false("exists", actual, None, path="resource.related"))) == (line,)


@pytest.mark.parametrize(
    ("value", "shown"),
    [({"__redacted": True, "reason": "sensitive"}, "hidden"), ({"__unknown": True}, "not known")],
)
def test_a_hidden_or_unknown_value_is_never_shown(value: Any, shown: str) -> None:
    assert _lines(_evaluation(_false("equal", value, "x"))) == (f'size is {shown}. It must be "x".',)


def test_a_value_too_long_to_show_is_described_by_its_length_never_cut_short() -> None:
    """Part of a secret a CI system masks whole would not be masked, so no part of a long value is shown."""
    (line,) = _lines(_evaluation(_false("equal", "a" * 100, "b")))
    assert line == 'size is a value of 102 characters. It must be "b".' and "aaa" not in line
    (shown,) = _lines(_evaluation(_false("equal", "a" * (MAX_VALUE_CHARS - 2), "b")))
    assert "a" * (MAX_VALUE_CHARS - 2) in shown


@pytest.mark.parametrize(
    ("actual", "shown"),
    [
        ({"type": "string", "length": 200}, "text of 200 characters"),
        ({"type": "array", "count": 9}, "a list of 9 items"),
        ({"type": "object"}, "an object"),
        (["a", {"__redacted": True}], "partly hidden"),
        (["a", {"__unknown": True}], "partly not known"),
    ],
)
def test_a_value_recorded_by_its_shape_is_worded(actual: Any, shown: str) -> None:
    assert _lines(_evaluation(_false("equal", actual, 1))) == (f"size is {shown}. It must be 1.",)


def test_a_value_that_is_not_known_says_why() -> None:
    unknown = {"__unknown": True, "reason": "known_after_deploy"}
    assert _lines(_evaluation(_false("equal", unknown, 1))) == (
        "size is not known. A value it reads is only known after the deployment. It must be 1.",
    )


def test_a_reference_operand_names_the_path_and_the_value_it_held() -> None:
    compared = {**_false("equal", 3, {"ref": "resource.after.minimum"}), "resolved": 7}
    assert _lines(_evaluation(compared)) == ("size is 3. It must be the value of minimum, 7.",)
    unresolved = {**compared, "resolved": None}
    assert _lines(_evaluation(unresolved)) == ("size is 3. It must be the value of minimum.",)


def test_a_comparison_that_names_no_path_falls_back_to_the_reason() -> None:
    nameless = {k: v for k, v in _false("equal", 2, 1).items() if k != "path"}
    assert _lines(_evaluation(nameless, reason="the policy's words")) == (f"{RULE_REASON}the policy's words",)


def test_only_the_comparisons_that_came_out_false_in_the_assertion_are_worded() -> None:
    passed = {**_false("equal", 7, 7), "status": "true"}
    guard = {**_false("equal", 3, 7), "clause": "when"}
    assert _lines(_evaluation(passed, guard, _false("equal", 1, 2))) == ("size is 1. It must be 2.",)


def test_more_comparisons_than_the_limit_are_counted_not_listed() -> None:
    lines = _lines(_evaluation(*(_false("equal", n, 99) for n in range(MAX_COMPARISONS + 2))))
    assert len(lines) == MAX_COMPARISONS + 1 and lines[-1] == "2 more comparisons are in the record."
    (*_, one_more) = _lines(_evaluation(*(_false("equal", n, 99) for n in range(MAX_COMPARISONS + 1))))
    assert one_more == "1 more comparison is in the record."


def test_without_comparisons_to_word_the_policys_reason_is_given() -> None:
    assert _lines(_evaluation(reason="the bucket is public")) == (f"{RULE_REASON}the bucket is public",)
    assert _lines({"observations": None, "policy_reason": None}) == ()


def test_every_reason_the_contract_gives_is_worded_by_the_contract() -> None:
    for status, codes in STATUS_REASONS.items():
        for code in codes:
            assert reason_sentence(code) == DISPLAY_WORDS.status_reasons[status][code].sentence.text


def test_a_reason_this_build_does_not_know_is_named_as_it_is() -> None:
    assert reason_sentence("something_new") == "Reason: something_new."


def test_a_check_that_is_not_every_part_must_hold_shows_the_policys_reason() -> None:
    """Under a negation or an "any of", a false comparison is not necessarily why the check failed."""
    evaluation = _evaluation(_false("equal", 3, 7), reason="assert: false; a negated expression held")
    assert failure_lines(evaluation, word_comparisons=False) == (
        f"{RULE_REASON}assert: false; a negated expression held",
    )


@pytest.mark.parametrize(
    ("check", "plain"),
    [
        ({"predicate": {}}, True),
        ({"all": [{"predicate": {}}, {"exists": {"in": "x", "where": {"not": {}}}}]}, True),
        ({"not": {"predicate": {}}}, False),
        ({"all": [{"predicate": {}}, {"any": [{"predicate": {}}]}]}, False),
        (None, False),
    ],
)
def test_only_a_check_that_asks_every_part_to_hold_has_its_comparisons_worded(check: Any, plain: bool) -> None:
    assert every_part_must_hold({"assert": check}) is plain


@pytest.mark.parametrize(
    ("text", "said"),
    [("no subject in scope", "No subject in scope."), ("ends with a stop.", "Ends with a stop.")],
)
def test_a_detail_becomes_a_sentence_with_one_full_stop(text: str, said: str) -> None:
    assert sentence(text) == said


def test_a_stage_is_named_in_prose_with_a_hyphen() -> None:
    assert stage_word("post_verify") == "post-verify" and stage_word("plan") == "plan"


def test_every_activity_of_the_contract_has_words_for_its_change() -> None:
    words = {name: change_words(name) for name in ACTIVITIES}
    assert words["image_build"] == "an image build" and len(set(words.values())) == len(ACTIVITIES)
