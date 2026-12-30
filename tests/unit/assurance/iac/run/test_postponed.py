"""Which plan-stage checks the plan stage postpones until after the deployment."""

from __future__ import annotations

import json
from typing import Any

import pytest
from iltero_schemas.change_types import IAC_CHANGE, evaluates_assertion
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.assertions.loader import load_assertions
from iltero.assurance.evaluation.compile import CompiledSet, compile_all
from iltero.assurance.iac.run.postponed import postponement
from tests.conftest import STARTER_FILES

ALL_STAGES = frozenset(Stage)
WITHOUT_POST_VERIFY = ALL_STAGES - {Stage.POST_VERIFY}


@pytest.fixture(scope="module")
def compiled() -> CompiledSet:
    # The contract's sample run holds the shipped check of storage encryption and a project's copy of it.
    copy = VECTORS / "assertions" / "ACME.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED.yaml"
    loaded = [*load_assertions(STARTER_FILES).assertions, *load_assertions([copy]).assertions]
    return compile_all(
        [a for a in loaded if Stage.PLAN in a.assertion.stages and evaluates_assertion(IAC_CHANGE.name, a.assertion)],
        (),
        (),
    )


@pytest.fixture(scope="module")
def postponed_record() -> dict[str, Any]:
    """The contract's record of a plan stage that postponed checks."""
    sample = VECTORS / "records" / "iac" / "local_run_postponed_storage_encryption.json"
    data: dict[str, Any] = json.loads(sample.read_bytes())
    return data


def _events(record: dict[str, Any]) -> list[dict[str, Any]]:
    return [event for event in record["events"] if event["evaluation"]["stage"] == "plan"]


def test_a_postponing_project_lists_the_check_the_contract_says_may_be_postponed(
    compiled: CompiledSet, postponed_record: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    found = postponement(
        "postpone",
        activity=IAC_CHANGE,
        compiled=compiled.assertions,
        events=_events(postponed_record),
        expected_stages=ALL_STAGES,
    )
    assert found.setting == "postpone"
    assert found.listed == postponed_record["stages"]["plan"]["postponed_checks"]
    assert found.gap == [{"kind": "checked_after_deployment", "count": 2}]
    assert "2 checks read a value that is known only after the deployment" in capsys.readouterr().err


def test_a_blocking_project_postpones_nothing(compiled: CompiledSet, postponed_record: dict[str, Any]) -> None:
    found = postponement(
        "block",
        activity=IAC_CHANGE,
        compiled=compiled.assertions,
        events=_events(postponed_record),
        expected_stages=ALL_STAGES,
    )
    assert (found.setting, found.listed, found.gap) == ("block", None, [])


def test_a_run_without_post_verify_blocks_and_says_why(
    compiled: CompiledSet, postponed_record: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    found = postponement(
        "postpone",
        activity=IAC_CHANGE,
        compiled=compiled.assertions,
        events=_events(postponed_record),
        expected_stages=WITHOUT_POST_VERIFY,
    )
    assert (found.setting, found.listed) == ("block", None)
    assert "does not include the post-verify stage" in capsys.readouterr().err


def test_a_check_whose_rule_the_run_did_not_compile_is_not_postponed(postponed_record: dict[str, Any]) -> None:
    found = postponement(
        "postpone",
        activity=IAC_CHANGE,
        compiled=(),
        events=_events(postponed_record),
        expected_stages=ALL_STAGES,
    )
    assert (found.setting, found.listed, found.gap) == ("postpone", [], [])


def test_a_run_without_post_verify_and_nothing_to_postpone_says_nothing(
    compiled: CompiledSet, capsys: pytest.CaptureFixture[str]
) -> None:
    found = postponement(
        "postpone", activity=IAC_CHANGE, compiled=compiled.assertions, events=[], expected_stages=WITHOUT_POST_VERIFY
    )
    assert found.setting == "block" and capsys.readouterr().err == ""
