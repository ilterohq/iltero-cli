"""A plan or state that already holds what only redaction writes is refused, as the contract's cases say.

A digest of a redacted plan or state cannot tell a marker redaction wrote from one the input already held. The CLI
refuses such an input when it reads it, before anything is redacted, digested or evaluated. Each case below is one of
the contract's refusal cases, read the way this CLI reads that input. The refusal names the file, never a value.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.iac.adapters.terraform.refresh import load_refresh_plan
from iltero.assurance.iac.adapters.terraform.state import state_of
from iltero.assurance.iac.state_digest import state_digest
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.core.exceptions import InvalidInputError
from tests.conftest import TERRAFORM, TERRAFORM_FIXTURES

REDACTION_CASES = Path(str(VECTORS)) / "redaction" / "iac"
POLICY = policy_from_config(None)
REFUSED = "uses a key reserved for redaction markers"


def _planted(name: str) -> list[dict[str, Any]]:
    """The contract's cases of ``name`` whose input already holds a marker or an object shaped like one."""
    cases: list[dict[str, Any]] = json.loads((REDACTION_CASES / name).read_bytes())["cases"]
    planted = [case for case in cases if "planted" in case["name"] or "lookalike" in case["name"]]
    assert len(planted) == 3
    return planted


def _values(tree: Any) -> list[str]:
    """Every string value in ``tree``, which a refusal must never repeat."""
    if isinstance(tree, dict):
        return [value for child in tree.values() for value in _values(child)]
    if isinstance(tree, list):
        return [value for child in tree for value in _values(child)]
    return [tree] if isinstance(tree, str) and len(tree) > 3 else []


@pytest.mark.parametrize("case", _planted("plan_inputs.json"), ids=lambda case: case["name"])
def test_a_plan_that_holds_a_marker_is_refused_when_it_is_read(case: dict[str, Any], tmp_path: Path) -> None:
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(case["plan"]), encoding="utf-8")
    with pytest.raises(InvalidInputError, match=REFUSED) as refused:
        TERRAFORM.read_plan(path)
    assert not [value for value in _values(case["plan"]) if value in str(refused.value) and value not in str(path)]


@pytest.mark.parametrize("case", _planted("state_inputs.json"), ids=lambda case: case["name"])
def test_a_state_that_holds_a_marker_is_refused_before_a_run_of_the_cli_s_own_names_it(case: dict[str, Any]) -> None:
    state = state_of(case["state"], "state.json", "sha256:" + "5" * 64)
    with pytest.raises(InvalidInputError, match=REFUSED) as refused:
        state_digest(TOOL_RUN_DIGESTS, state, POLICY, named="state.json")
    assert not [value for value in _values(case["state"]) if value in str(refused.value)]


def test_a_refresh_only_plan_whose_state_holds_a_marker_is_refused_before_a_run_of_the_cli_s_own_names_it(
    tmp_path: Path,
) -> None:
    """A refresh-only plan may hold markers in what it reports, so its state is checked when a run names it."""
    plan = json.loads((TERRAFORM_FIXTURES / "checks" / "refresh.json").read_bytes())
    resource = plan["prior_state"]["values"]["root_module"]["resources"][0]
    resource["values"] = {**resource["values"], "planted": {"__unknown": True, "reason": "known_after_deploy"}}
    path = tmp_path / "refresh.json"
    path.write_text(json.dumps(plan), encoding="utf-8")
    with pytest.raises(InvalidInputError, match=REFUSED):
        state_digest(TOOL_RUN_DIGESTS, load_refresh_plan(path).state, POLICY, named="refresh.json")
