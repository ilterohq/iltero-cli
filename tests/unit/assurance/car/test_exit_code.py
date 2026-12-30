"""The exit code the CLI gives a stage from its counts: each condition, and the order when several hold."""

from __future__ import annotations

from typing import Any

import pytest
from iltero_schemas.models.common.coverage import STATUSES, Coverage

from iltero.assurance.car.exit_code import stage_exit_code
from iltero.core.exit_codes import ExitCode


def _coverage(
    *, required: int = 1, postponed: int = 0, for_a_server: int = 0, excepted: int = 0, **counts: int
) -> Coverage:
    """A stage's coverage with ``counts`` of each status over one assertion, ``postponed`` checks postponed,
    ``for_a_server`` checks only a server decides and ``excepted`` failed checks a served exception covers."""
    status_counts = dict.fromkeys(STATUSES, 0) | counts
    total = sum(status_counts.values())
    made = total - status_counts["not_evaluated"]
    gaps: list[dict[str, Any]] = []
    if for_a_server:
        gaps.append({"kind": "value_only_a_server_supplies", "count": for_a_server})
    if postponed:
        gaps.append({"kind": "checked_after_deployment", "count": postponed})
    return Coverage.model_validate(
        {
            "subjects_in_scope": {
                "value": total,
                "counted_from": "plan_resource_enumeration",
                "source_digest": "sha256:" + "0" * 64,
                "removed_by_plan": 0,
                "excluded": [],
            },
            "subjects_evaluated": made,
            "assertions_required": {
                "value": required,
                "origin": "project_files",
                "required_assertion_digest": "sha256:" + "1" * 64,
            },
            "assertions_evaluated": required if made else 0,
            "subjects_per_assertion": {"A@1": total} if required else {},
            "status_counts": status_counts,
            "failed_checks_excepted": excepted,
            # One evaluator gave every evaluation.
            "evaluator_status_counts": {"opa": status_counts} if total else {},
            "evaluations": total,
            "gaps": gaps,
            "truncated": {"value": False, "limit": None, "reason": None},
            "sampled": False,
            "substituted_inputs": [],
        }
    )


@pytest.mark.parametrize(
    ("counts", "code"),
    [
        ({"pass": 2}, ExitCode.OK),
        ({"pass": 1, "not_applicable": 1}, ExitCode.OK),
        ({"pass": 1, "fail": 1}, ExitCode.ASSERTION_FAILED),
        ({"pass": 1, "unknown": 1}, ExitCode.INDETERMINATE),
        ({"pass": 1, "error": 1}, ExitCode.EVALUATOR_ERROR),
        ({"pass": 1, "not_evaluated": 1}, ExitCode.COVERAGE_GAP),
    ],
    ids=["passed", "did not apply", "failed", "undecided", "evaluator error", "not run"],
)
def test_each_condition_gives_its_code(counts: dict[str, int], code: ExitCode) -> None:
    assert stage_exit_code(_coverage(**counts)) is code


@pytest.mark.parametrize(
    ("counts", "code"),
    [
        ({"fail": 1, "not_evaluated": 1}, ExitCode.COVERAGE_GAP),
        ({"fail": 1, "error": 1}, ExitCode.EVALUATOR_ERROR),
        ({"fail": 1, "unknown": 1}, ExitCode.INDETERMINATE),
        ({"error": 1, "not_evaluated": 1}, ExitCode.COVERAGE_GAP),
        ({"unknown": 1, "error": 1}, ExitCode.EVALUATOR_ERROR),
    ],
    ids=[
        "a missing check before a failure",
        "an error before a failure",
        "undecided before a failure",
        "a missing check before an error",
        "an error before undecided",
    ],
)
def test_when_several_hold_the_one_that_ranks_highest_wins(counts: dict[str, int], code: ExitCode) -> None:
    """A missing check comes first, so a failure never hides that the stage did not run every required check."""
    assert stage_exit_code(_coverage(**counts)) is code


def test_a_check_postponed_until_after_the_deployment_is_not_undecided() -> None:
    assert stage_exit_code(_coverage(unknown=1, postponed=1)) is ExitCode.OK


@pytest.mark.parametrize(
    ("counts", "for_a_server", "code"),
    [
        ({"pass": 1, "unknown": 1}, 1, ExitCode.OK),
        ({"pass": 1, "unknown": 2}, 2, ExitCode.OK),
        ({"pass": 1, "unknown": 2}, 1, ExitCode.INDETERMINATE),
        ({"unknown": 1}, 1, ExitCode.INDETERMINATE),
        ({"unknown": 1, "not_applicable": 1}, 1, ExitCode.INDETERMINATE),
        ({"pass": 1, "fail": 1, "unknown": 1}, 1, ExitCode.ASSERTION_FAILED),
        ({"pass": 1, "error": 1, "unknown": 1}, 1, ExitCode.EVALUATOR_ERROR),
        ({"pass": 1, "not_evaluated": 1, "unknown": 1}, 1, ExitCode.COVERAGE_GAP),
    ],
    ids=[
        "another check passed",
        "two such checks",
        "another check is undecided",
        "no check passed",
        "the other check did not apply",
        "another check failed",
        "an evaluator failed",
        "a check was not run",
    ],
)
def test_a_check_only_a_server_decides_keeps_the_stage_undecided_unless_another_check_passed(
    counts: dict[str, int], for_a_server: int, code: ExitCode
) -> None:
    assert stage_exit_code(_coverage(**counts, for_a_server=for_a_server)) is code


def test_a_stage_passes_with_a_postponed_check_and_one_only_a_server_decides() -> None:
    assert stage_exit_code(_coverage(**{"pass": 1, "unknown": 2}, postponed=1, for_a_server=1)) is ExitCode.OK


def test_a_stage_required_to_evaluate_no_assertion_is_a_gap() -> None:
    """It failed nothing, but it checked nothing, so it never passes."""
    assert stage_exit_code(_coverage(required=0)) is ExitCode.COVERAGE_GAP


def test_a_stage_whose_every_failed_check_a_served_exception_covers_passes() -> None:
    assert stage_exit_code(_coverage(**{"pass": 1, "fail": 2}, excepted=2)) is ExitCode.OK


def test_a_failed_check_no_served_exception_covers_still_fails_the_stage() -> None:
    assert stage_exit_code(_coverage(**{"pass": 1, "fail": 2}, excepted=1)) is ExitCode.ASSERTION_FAILED


def test_an_excepted_failure_does_not_hide_an_undecided_check() -> None:
    assert stage_exit_code(_coverage(**{"fail": 1, "unknown": 1}, excepted=1)) is ExitCode.INDETERMINATE


def test_an_excepted_failure_does_not_hide_an_evaluator_error() -> None:
    assert stage_exit_code(_coverage(**{"fail": 1, "error": 1}, excepted=1)) is ExitCode.EVALUATOR_ERROR


def test_an_excepted_failure_does_not_hide_a_required_check_that_was_not_made() -> None:
    assert stage_exit_code(_coverage(**{"fail": 1, "not_evaluated": 1}, excepted=1)) is ExitCode.COVERAGE_GAP
