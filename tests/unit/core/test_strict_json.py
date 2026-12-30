"""The strict JSON reader every input and every server answer goes through."""

from __future__ import annotations

import json

import pytest

from iltero.core.strict_json import DuplicateKeyError, strict_loads


def test_plain_json_is_read() -> None:
    assert strict_loads(b'{"a": [1, 2.5, null, true]}') == {"a": [1, 2.5, None, True]}


def test_a_key_given_twice_is_refused_at_any_depth() -> None:
    with pytest.raises(DuplicateKeyError):
        strict_loads(b'{"a": {"b": 1, "b": 2}}')


@pytest.mark.parametrize("constant", [b"NaN", b"Infinity", b"-Infinity"])
def test_nan_and_infinity_are_refused(constant: bytes) -> None:
    with pytest.raises(ValueError, match="NaN and Infinity are not JSON"):
        strict_loads(b'{"a": ' + constant + b"}")


def test_bytes_that_are_not_utf8_are_refused() -> None:
    with pytest.raises(UnicodeDecodeError):
        strict_loads(b'{"a": "\xff"}')


def test_text_that_is_not_json_is_refused() -> None:
    with pytest.raises(json.JSONDecodeError):
        strict_loads(b"{")
