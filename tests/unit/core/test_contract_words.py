"""The words a document model uses, which a message about a refused document may show."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Literal

from pydantic import BaseModel, Discriminator, Field, Tag

from iltero.core.contract_words import contract_words


class _Colour(StrEnum):
    RED = "red_colour"


class _Shape(BaseModel):
    edge_count: int
    named: Annotated[str, Field(alias="displayName")]
    kind: Literal["polygon_kind"] | None
    colours: dict[_Colour, list[Literal["shade_word"]]]


def test_a_model_s_field_names_and_aliases_are_words() -> None:
    assert {"edge_count", "named", "displayName"} <= contract_words()


def test_fixed_values_at_any_depth_are_words() -> None:
    assert {"polygon_kind", "red_colour", "shade_word"} <= contract_words()


def test_a_model_s_name_is_a_word() -> None:
    assert "_Shape" in contract_words()


def test_a_model_defined_after_an_earlier_call_is_included() -> None:
    contract_words()

    class _Late(BaseModel):
        late_field_word: int

    assert "late_field_word" in contract_words()


def test_the_tag_of_a_branch_is_a_word() -> None:
    class _Tagged(BaseModel):
        shape: Annotated[
            Annotated[_Shape, Tag("tagged_branch_word")] | Annotated[int, Tag("other_branch_word")],
            Discriminator(lambda value: "tagged_branch_word" if isinstance(value, dict) else "other_branch_word"),
        ]

    assert {"tagged_branch_word", "other_branch_word"} <= contract_words()
