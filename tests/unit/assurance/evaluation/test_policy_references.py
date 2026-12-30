"""What a hand-written policy may read: its own package and its input, nothing else from ``data``."""

from __future__ import annotations

from typing import Any

import pytest

from iltero.assurance.evaluation.policy_references import foreign_data_reference

OWN = ("data", "iltero", "assertions", "ACME.A")


def _ref(*terms: tuple[str, Any]) -> dict[str, Any]:
    return {"type": "ref", "value": [{"type": kind, "value": value} for kind, value in terms]}


DATA = ("var", "data")
OWN_TERMS = [("string", "iltero"), ("string", "assertions"), ("string", "ACME.A")]


def _rule(reference: dict[str, Any]) -> dict[str, Any]:
    return {"rules": [{"body": [{"index": 0, "terms": reference}]}]}


def test_a_reference_to_another_package_is_found() -> None:
    other = _ref(DATA, ("string", "iltero"), ("string", "assertions"), ("string", "ACME.B"), ("string", "evaluate"))
    assert foreign_data_reference(_rule(other), OWN) == "data.iltero.assertions.ACME.B.evaluate"


def test_an_import_of_another_package_is_found() -> None:
    parsed = {"imports": [{"path": _ref(DATA, ("string", "lib"), ("string", "x"))}]}
    assert foreign_data_reference(parsed, OWN) == "data.lib.x"


def test_a_reference_to_data_with_a_computed_key_is_found() -> None:
    computed = _ref(DATA, ("ref", [{"type": "var", "value": "input"}]))
    assert foreign_data_reference(_rule(computed), OWN) == "data[...]"


def test_data_alone_is_found() -> None:
    assert foreign_data_reference(_rule(_ref(DATA)), OWN) == "data"


def test_a_computed_key_before_the_package_ends_is_found() -> None:
    cut = _ref(DATA, ("string", "iltero"), ("var", "x"), ("string", "ACME.A"))
    assert foreign_data_reference(_rule(cut), OWN) == "data.iltero[...].ACME.A"


def test_a_reference_within_its_own_package_is_allowed() -> None:
    own = _ref(DATA, *OWN_TERMS, ("string", "helper"), ("var", "k"))
    assert foreign_data_reference(_rule(own), OWN) is None
    assert foreign_data_reference({"imports": [{"path": _ref(DATA, *OWN_TERMS)}]}, OWN) is None


@pytest.mark.parametrize("path", [("input", "x"), ("future", "keywords")])
def test_a_read_that_does_not_start_at_data_is_allowed(path: tuple[str, str]) -> None:
    parsed = {"imports": [{"path": _ref(("var", path[0]), ("string", path[1]))}]}
    assert foreign_data_reference(parsed, OWN) is None


@pytest.mark.parametrize("position", [0, 1, 2])
def test_a_variable_named_like_a_part_of_its_own_package_is_found(position: int) -> None:
    """A variable named ``iltero``, ``assertions`` or after the assertion can hold another value, so it is refused."""
    terms = list(OWN_TERMS)
    terms[position] = ("var", OWN[position + 1])
    disguised = _ref(DATA, *terms, ("string", "deny"))
    assert foreign_data_reference(_rule(disguised), OWN) is not None
