"""A list under an item of a report: how it is written, and the rule on its length."""

from __future__ import annotations

import pytest

from iltero.assurance.car.report.html import _block as html_block
from iltero.assurance.car.report.markdown import _block as markdown_block
from iltero.assurance.car.report.model import Items


def test_a_list_under_an_item_is_written_as_nested_lines_in_markdown() -> None:
    items = Items(("first", "second"), (("a", "b"), ()))
    assert markdown_block(items) == ["- first", "  - a", "  - b", "- second"]


def test_a_list_under_an_item_is_written_as_a_nested_list_in_html() -> None:
    items = Items(("first", "second"), (("a", "b"), ()))
    assert html_block(items) == "<ul><li>first<ul><li>a</li><li>b</li></ul></li><li>second</li></ul>"


def test_items_without_a_list_under_them_are_written_flat() -> None:
    assert markdown_block(Items(("only",))) == ["- only"]
    assert html_block(Items(("only",))) == "<ul><li>only</li></ul>"


def test_a_list_under_items_needs_one_list_for_each_item() -> None:
    with pytest.raises(ValueError, match="one list for each item"):
        Items(("first", "second"), (("a",),))
