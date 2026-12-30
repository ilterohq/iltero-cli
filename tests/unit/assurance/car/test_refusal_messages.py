"""A message about a refused record or evaluation input never repeats the text the document holds.

Each test plants a marker in one place of a real document at a time: in place of a value, or of a map key. When the
contract refuses the changed document, the CLI's message about it must not hold the marker. A rule that quoted a
value would fail here.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from copy import deepcopy
from typing import Any

import pytest
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.vectors.paths import VECTORS
from pydantic import BaseModel, ValidationError

from iltero.core.exceptions import contract_problems

# Made only of letters and digits, so a place would show it if it were taken for a word.
MARKER = "QZMARKER7Q"
# What a planted key holds. No rule takes a list of lists here, so the key's value breaks a rule and the message must
# place that problem without naming the key.
BROKEN_VALUE = [[MARKER]]


def _vector(*parts: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(VECTORS.joinpath(*parts).read_text(encoding="utf-8"))
    return document


def _planted(document: Any) -> Iterator[Any]:
    """The document once for each value and each map key, with the marker in its place.

    A planted key holds a value that breaks a rule, so the message must place a problem under it.
    """
    paths: list[tuple[Any, ...]] = []
    pending: list[tuple[Any, tuple[Any, ...]]] = [(document, ())]
    while pending:
        node, path = pending.pop()
        if isinstance(node, dict):
            for key, child in node.items():
                paths.append((*path, ("key", key)))
                pending.append((child, (*path, key)))
        elif isinstance(node, list):
            pending.extend((child, (*path, index)) for index, child in enumerate(node))
        elif isinstance(node, str):
            paths.append(path)
    for path in paths:
        changed = deepcopy(document)
        *steps, last = path
        holder = changed
        for step in steps:
            holder = holder[step]
        if isinstance(last, tuple):
            del holder[last[1]]
            holder[MARKER] = BROKEN_VALUE
        else:
            holder[last] = MARKER
        yield changed


@pytest.mark.parametrize(
    ("model", "parts", "context"),
    [
        (CAR, ("records", "iac", "local_run_deployed.json"), {SKIP_INTEGRITY_CHECKS: True}),
        (AssuranceContext, ("contexts", "iac", "post_deploy.json"), None),
    ],
    ids=["a record", "an evaluation input"],
)
def test_no_refusal_repeats_a_planted_value_or_key(
    model: type[BaseModel], parts: tuple[str, ...], context: dict[str, bool] | None
) -> None:
    refused = 0
    for document in _planted(_vector(*parts)):
        try:
            model.model_validate(document, context=context)
        except ValidationError as exc:
            refused += 1
            assert MARKER not in contract_problems(exc)
    # The marker breaks most places, so the test reads many refusals.
    assert refused > 100
