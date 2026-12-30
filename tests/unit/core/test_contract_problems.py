"""The one line that says what the contract refuses in a document."""

from __future__ import annotations

import json
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, Literal

import pytest
from iltero_schemas.vectors.paths import VECTORS
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Discriminator,
    Field,
    Tag,
    TypeAdapter,
    ValidationError,
    model_validator,
)

from iltero.core.exceptions import MAX_PROBLEM_TEXT, MAX_PROBLEMS_NAMED, MAX_PROBLEMS_READ, contract_problems


class _Items(BaseModel):
    model_config = ConfigDict(extra="forbid")
    items: list[int]

    @model_validator(mode="after")
    def _not_too_many(self) -> _Items:
        if len(self.items) > 2:
            raise ValueError("at most two items")
        return self


def _refused(document: Any) -> ValidationError:
    with pytest.raises(ValidationError) as caught:
        _Items.model_validate(document)
    return caught.value


def test_each_problem_names_where_it_is() -> None:
    assert contract_problems(_refused({"items": [1, "x"]})).startswith("items.1: ")


def test_a_problem_with_the_input_itself_names_the_input() -> None:
    assert contract_problems(_refused([])).startswith("input: ")


@pytest.mark.parametrize("key", ["\x1b[2Jodd key", "ghp_" + "a" * 36, "extra"])
def test_a_key_the_contract_does_not_name_is_never_shown(key: str) -> None:
    """The message names the part that holds the key, never the key, which could be any text."""
    line = contract_problems(_refused({"items": [], key: 1}))
    assert line == "input: Extra inputs are not permitted"


class _Stages(BaseModel):
    stages: dict[Literal["plan", "apply"], int]


def test_a_map_key_the_contract_refuses_is_never_shown() -> None:
    with pytest.raises(ValidationError) as caught:
        _Stages.model_validate({"stages": {"ghp_" + "a" * 36: 1}})
    line = contract_problems(caught.value)
    assert line.startswith("stages.?: ") and "ghp_" not in line


def test_a_nested_key_the_contract_does_not_name_is_placed_by_the_part_that_holds_it() -> None:
    class _Outer(BaseModel):
        model_config = ConfigDict(extra="forbid")
        inner: _Items

    with pytest.raises(ValidationError) as caught:
        _Outer.model_validate({"inner": {"items": [], "secret_name": 1}})
    assert contract_problems(caught.value) == "inner: Extra inputs are not permitted"


def test_problems_past_the_first_few_are_counted() -> None:
    line = contract_problems(_refused({"items": ["x"] * (MAX_PROBLEMS_NAMED + 2)}))
    assert line.startswith("items.0: ") and line.endswith("; and 2 more")
    assert line.count("; ") == MAX_PROBLEMS_NAMED


def test_a_document_with_very_many_problems_is_described_by_their_count() -> None:
    count = MAX_PROBLEMS_READ + 1
    assert contract_problems(_refused({"items": ["x"] * count})) == f"{count} problems"


def test_the_names_pydantic_gives_its_own_rules_are_left_out() -> None:
    adapter: TypeAdapter[Any] = TypeAdapter(Annotated[int, AfterValidator(lambda value: value)] | None)
    with pytest.raises(ValidationError) as caught:
        adapter.validate_python("x")
    assert "[" not in contract_problems(caught.value)


def test_an_error_that_is_not_the_contract_s_reads_as_itself() -> None:
    assert contract_problems(ValueError("not a number")) == "not a number"


def test_a_long_problem_text_is_cut() -> None:
    line = contract_problems(_refused({"items": [], "x": 1}))
    assert len(line) <= len("input: ") + MAX_PROBLEM_TEXT


def test_a_rule_the_contract_states_reads_as_the_contract_says_it() -> None:
    assert contract_problems(_refused({"items": [1, 2, 3]})) == "input: at most two items"


class _Kind(BaseModel):
    kind: Literal["a"]


class _Other(BaseModel):
    kind: Literal["b"]


def test_a_kind_the_field_does_not_take_is_not_repeated() -> None:
    adapter: TypeAdapter[Any] = TypeAdapter(Annotated[_Kind | _Other, Field(discriminator="kind")])
    with pytest.raises(ValidationError) as caught:
        adapter.validate_python({"kind": "SECRET"})
    line = contract_problems(caught.value)
    assert "SECRET" not in line
    assert line.endswith("the kind it names does not match any of the expected tags: 'a', 'b'")


def test_a_key_shaped_like_a_rule_name_of_another_kind_is_never_shown() -> None:
    assert contract_problems(_refused({"items": [], "zz[1]": 1})) == "input: Extra inputs are not permitted"


class _Counts(BaseModel):
    counts: dict[str, int]


def _counts_refused(document: Any) -> ValidationError:
    with pytest.raises(ValidationError) as caught:
        _Counts.model_validate(document)
    return caught.value


def test_a_plain_map_key_whose_value_breaks_a_rule_is_never_shown() -> None:
    """The key is text the document chose, so the message places the problem without it."""
    line = contract_problems(_counts_refused({"counts": {"AKIAPLAINKEY": "x"}}))
    assert line.startswith("counts.?: ") and "AKIAPLAINKEY" not in line


def test_a_map_key_the_contract_names_is_shown() -> None:
    with pytest.raises(ValidationError) as caught:
        _Stages.model_validate({"stages": {"plan": "x"}})
    assert contract_problems(caught.value).startswith("stages.plan: ")


class _Left(BaseModel):
    kind: Literal["left"]
    size: int


class _Right(BaseModel):
    kind: Literal["right"]
    size: int


def test_the_branch_of_a_choice_is_named_by_its_kind() -> None:
    adapter: TypeAdapter[Any] = TypeAdapter(Annotated[_Left | _Right, Field(discriminator="kind")])
    with pytest.raises(ValidationError) as caught:
        adapter.validate_python({"kind": "right", "size": "x"})
    assert contract_problems(caught.value).startswith("right.size: ")


def test_in_the_user_s_own_file_a_plain_key_is_shown_so_the_user_can_find_it() -> None:
    line = contract_problems(_counts_refused({"counts": {"production": "x"}}), show_document_keys=True)
    assert line.startswith("counts.production: ")


def test_in_the_user_s_own_file_a_key_the_model_does_not_take_is_named() -> None:
    line = contract_problems(_refused({"items": [], "itmes": 1}), show_document_keys=True)
    assert line == "itmes: Extra inputs are not permitted"


def test_in_the_user_s_own_file_a_key_that_is_not_plain_is_still_never_shown() -> None:
    line = contract_problems(_refused({"items": [], "\x1b[2Jodd key": 1}), show_document_keys=True)
    assert line == "?: Extra inputs are not permitted"


class _Hue(StrEnum):
    BLUE = "blue_hue"


@pytest.mark.parametrize(
    "annotation", [Literal["l1", "l2"] | int, _Hue | int], ids=["a choice of fixed words", "a choice of an enum"]
)
def test_the_label_pydantic_gives_a_branch_of_fixed_values_is_left_out(annotation: Any) -> None:
    adapter: TypeAdapter[Any] = TypeAdapter(annotation)
    with pytest.raises(ValidationError) as caught:
        adapter.validate_python("x")
    line = contract_problems(caught.value)
    assert line.startswith("input: ") and "?" not in line.split(": ")[0]


class _Chosen(BaseModel):
    chosen: Annotated[
        Annotated[_Left, Tag("left_branch")] | Annotated[_Right, Tag("right_branch")],
        Discriminator(lambda value: "left_branch" if value.get("kind") == "left" else "right_branch"),
    ]


def test_a_branch_chosen_by_a_function_is_named_by_its_tag() -> None:
    with pytest.raises(ValidationError) as caught:
        _Chosen.model_validate({"chosen": {"kind": "left", "size": "x"}})
    assert contract_problems(caught.value).startswith("chosen.left_branch.size: ")


def test_a_branch_of_a_plain_choice_of_models_is_named_by_its_model() -> None:
    adapter: TypeAdapter[Any] = TypeAdapter(_Left | _Right)
    with pytest.raises(ValidationError) as caught:
        adapter.validate_python({"kind": "left", "size": "x"})
    assert contract_problems(caught.value).startswith("_Left.size: ")


class _Numbered(BaseModel):
    numbered: dict[int, int]


def test_a_number_too_large_to_be_a_position_in_a_list_is_never_shown() -> None:
    """A map with number keys can come from YAML. A long number there is text the document chose."""
    with pytest.raises(ValidationError) as caught:
        _Numbered.model_validate({"numbered": {4111111111111111: "x"}})
    line = contract_problems(caught.value)
    assert line.startswith("numbered.?: ") and "4111111111111111" not in line


def _vector_messages() -> list[str]:
    folder = Path(str(VECTORS))
    found: list[str] = []
    for path in sorted(folder.rglob("cases.json")):
        cases = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(cases, list):
            found.extend(
                case["message"] for case in cases if isinstance(case, dict) and isinstance(case.get("message"), str)
            )
    return found


def test_no_message_in_the_contract_s_vectors_is_longer_than_the_text_a_message_shows_for_a_problem() -> None:
    messages = _vector_messages()
    assert messages
    assert [each for each in messages if len(each) > MAX_PROBLEM_TEXT] == []
