"""The CLI parses each YAML document once and hands every caller its own copy."""

from __future__ import annotations

import hashlib
from unittest.mock import patch

import pytest
from iltero_schemas.ast.document import DocumentError, load_document

from iltero.assurance import documents
from iltero.assurance.documents import KEPT_DOCUMENTS, parsed_document

_TEXT = "kind: example\nspec:\n  items: [a, b]\n"


@pytest.fixture(autouse=True)
def _empty_cache() -> None:
    KEPT_DOCUMENTS.clear()


def _key(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_a_document_gives_what_the_contract_reader_gives() -> None:
    assert parsed_document(_TEXT) == load_document(_TEXT)


def test_the_same_text_is_parsed_only_once() -> None:
    with patch.object(documents, "load_document", wraps=load_document) as reader:
        parsed_document(_TEXT)
        parsed_document(_TEXT)
    assert reader.call_count == 1


def test_a_caller_that_changes_its_copy_does_not_change_what_the_next_caller_reads() -> None:
    first = parsed_document(_TEXT)
    first["spec"]["items"].append("c")
    assert parsed_document(_TEXT)["spec"]["items"] == ["a", "b"]


def test_a_refused_document_is_refused_again_and_never_kept() -> None:
    for _ in range(2):
        with pytest.raises(DocumentError):
            parsed_document("a: &anchor 1\nb: *anchor\n")
    assert KEPT_DOCUMENTS.keys() == []


def test_the_document_read_least_recently_is_dropped_when_the_kept_text_is_over_the_limit() -> None:
    one, two, three = "name: one\n", "name: two\n", "name: three\n"
    # Room for two of these short documents, not three.
    with patch.object(documents, "MAX_KEPT_TEXT_BYTES", len(one) + len(three)):
        parsed_document(one)
        parsed_document(two)
        parsed_document(one)
        parsed_document(three)
    assert KEPT_DOCUMENTS.keys() == [_key(one), _key(three)]
