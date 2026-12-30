"""A run whose own names the redaction policy would hide is refused before the plan stage writes anything."""

from __future__ import annotations

from typing import Any

import pytest
from iltero_schemas.models.common.context_parts import Source

from iltero.assurance.iac.run.given_names import refuse_names_the_policy_hides
from iltero.assurance.redaction.policy import policy_from_config
from iltero.config.schema import RedactionConfig
from iltero.core.exceptions import InvalidInputError
from tests.golden.iac.refresh import COMMIT, SCOPE, SOURCE, UNIT

POLICY = policy_from_config(RedactionConfig(additional_paths=[], exempt_paths=[]))
# Named like an access token: the prefix, then sixteen characters or more.
TOKEN_SHAPED = "irt_" + "model_calibration_update"


def _refuse(**given: Any) -> None:
    refuse_names_the_policy_hides(POLICY, **{"source": SOURCE, "scope": SCOPE, "unit": UNIT, **given})


def test_ordinary_names_are_accepted() -> None:
    _refuse()


def test_a_unit_named_like_an_access_token_is_refused_by_its_field() -> None:
    with pytest.raises(InvalidInputError, match="^unit: ") as raised:
        _refuse(unit=TOKEN_SHAPED)
    assert TOKEN_SHAPED not in str(raised.value)


def test_a_branch_named_like_an_access_token_is_refused_by_its_field() -> None:
    source = Source(vcs="git", commit={"sha": COMMIT}, ref={"type": "branch", "name": f"feature/{TOKEN_SHAPED}"})
    with pytest.raises(InvalidInputError, match="^source.ref.name: ") as raised:
        _refuse(source=source)
    assert TOKEN_SHAPED not in str(raised.value)
