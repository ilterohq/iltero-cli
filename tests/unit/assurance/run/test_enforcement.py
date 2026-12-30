"""When advisory mode may lower a stage's code, and the checks it never waives."""

from __future__ import annotations

from typing import get_args

import pytest
from iltero_schemas.change_types import IAC_CHANGE, IMAGE_DEPLOY
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.fields import Status

from iltero.assurance.run.enforcement import (
    ADVISORY,
    ENFORCING,
    LET_ADVISORY_WAIVE,
    advisory_may_waive,
    blocking_checks,
    checks_enforced_in_advisory_mode,
    waived_code,
)
from iltero.assurance.run.findings import FINDING_STATUSES
from iltero.core.exit_codes import ExitCode

# One of the checks the contract enforces in advisory mode, and a check it does not.
ENFORCED = sorted(IAC_CHANGE.enforced_in_advisory_mode)[0]
ORDINARY = "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED"


@pytest.mark.parametrize("status", ["fail", "unknown", "error", "not_evaluated"])
def test_advisory_mode_never_waives_an_enforced_check_that_did_not_pass_or_apply(status: str) -> None:
    assert not advisory_may_waive([(ORDINARY, "fail"), (ENFORCED, status)], IAC_CHANGE.enforced_in_advisory_mode)


@pytest.mark.parametrize("status", ["pass", "not_applicable"])
def test_advisory_mode_waives_the_other_checks_when_every_enforced_check_passed_or_did_not_apply(status: str) -> None:
    assert advisory_may_waive(
        [(ORDINARY, "fail"), (ORDINARY, "unknown"), (ENFORCED, status)], IAC_CHANGE.enforced_in_advisory_mode
    )


def test_a_stage_with_no_results_may_be_waived() -> None:
    assert advisory_may_waive([], IAC_CHANGE.enforced_in_advisory_mode)


def test_the_statuses_that_let_advisory_waive_and_the_finding_statuses_split_the_contract_s_statuses() -> None:
    """A finding is exactly a result that blocks the waiver, so the CLI's exit code and the record's always agree."""
    assert not LET_ADVISORY_WAIVE & FINDING_STATUSES
    assert LET_ADVISORY_WAIVE | FINDING_STATUSES == set(get_args(Status))


def test_the_checks_that_block_the_waiver_are_named_once_in_id_order() -> None:
    later, earlier = sorted(IAC_CHANGE.enforced_in_advisory_mode)[1], sorted(IAC_CHANGE.enforced_in_advisory_mode)[0]
    results = [(later, "unknown"), (earlier, "fail"), (earlier, "unknown"), (ORDINARY, "fail")]
    assert blocking_checks(results, IAC_CHANGE.enforced_in_advisory_mode) == [earlier, later]


@pytest.mark.parametrize(
    ("mode", "results", "code"),
    [
        (ADVISORY, [(ORDINARY, "unknown")], ExitCode.OK),
        (ADVISORY, [(ENFORCED, "unknown")], ExitCode.INDETERMINATE),
        (ENFORCING, [(ORDINARY, "unknown")], ExitCode.INDETERMINATE),
    ],
    ids=["advisory waives an ordinary check", "advisory never waives an enforced check", "enforcing waives nothing"],
)
def test_a_stage_s_code_is_waived_only_where_advisory_mode_may(
    mode: str, results: list[tuple[str, str]], code: ExitCode
) -> None:
    assert (
        waived_code(Stage.PRE_DEPLOY, mode, ExitCode.INDETERMINATE, results, IAC_CHANGE.enforced_in_advisory_mode)
        is code
    )


def test_advisory_mode_never_lowers_a_code_after_the_deployment() -> None:
    assert (
        waived_code(Stage.POST_DEPLOY, ADVISORY, ExitCode.ASSERTION_FAILED, [], IAC_CHANGE.enforced_in_advisory_mode)
        is ExitCode.ASSERTION_FAILED
    )


@pytest.mark.parametrize("stage", [Stage.PLAN, Stage.PRE_DEPLOY])
def test_a_stage_before_the_deployment_names_its_activitys_fixed_checks(stage: Stage) -> None:
    assert checks_enforced_in_advisory_mode(IAC_CHANGE, stage, None) == sorted(IAC_CHANGE.enforced_in_advisory_mode)


@pytest.mark.parametrize("stage", [Stage.POST_DEPLOY, Stage.POST_VERIFY])
def test_a_stage_after_the_deployment_names_no_checks(stage: Stage) -> None:
    assert checks_enforced_in_advisory_mode(IAC_CHANGE, stage, None) is None


def test_an_image_deploy_names_an_empty_list_before_the_deployment() -> None:
    assert checks_enforced_in_advisory_mode(IMAGE_DEPLOY, Stage.PRE_DEPLOY, None) == []


def test_a_check_outside_the_stages_list_does_not_block_advisory_mode() -> None:
    assert waived_code(Stage.PRE_DEPLOY, ADVISORY, ExitCode.ASSERTION_FAILED, [(ENFORCED, "fail")], ()) is ExitCode.OK


def test_a_check_the_stage_lists_blocks_advisory_mode() -> None:
    results = [(ORDINARY, "fail")]
    assert (
        waived_code(Stage.PLAN, ADVISORY, ExitCode.ASSERTION_FAILED, results, [ORDINARY]) is ExitCode.ASSERTION_FAILED
    )


@pytest.mark.parametrize("stage", [Stage.PLAN, Stage.PRE_DEPLOY])
def test_a_served_list_adds_to_the_fixed_list_before_the_deployment_and_the_union_is_sorted(stage: Stage) -> None:
    fixed = IAC_CHANGE.enforced_in_advisory_mode
    assert checks_enforced_in_advisory_mode(IAC_CHANGE, stage, ["b-check", "a-check"]) == sorted(
        {*fixed, "a-check", "b-check"}
    )


@pytest.mark.parametrize("stage", [Stage.PLAN, Stage.PRE_DEPLOY])
def test_a_served_list_never_makes_the_list_smaller_than_the_fixed_one(stage: Stage) -> None:
    assert checks_enforced_in_advisory_mode(IAC_CHANGE, stage, []) == sorted(IAC_CHANGE.enforced_in_advisory_mode)


@pytest.mark.parametrize("stage", [Stage.POST_DEPLOY, Stage.POST_VERIFY])
def test_a_served_list_is_not_recorded_after_the_deployment(stage: Stage) -> None:
    assert checks_enforced_in_advisory_mode(IAC_CHANGE, stage, ["a-check"]) is None
