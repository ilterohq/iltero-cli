"""The checks a run's settings enforce in advisory mode, and the setting for exceptions the run's starter approved."""

from __future__ import annotations

from typing import Any

import pytest
from iltero_schemas.change_types import IAC_CHANGE
from pydantic import ValidationError

from iltero.cloud.image.build_session import served_build
from iltero.cloud.models.runs import RunTokenResponse
from iltero.cloud.session import served_change_run
from tests.unit.cloud.conftest import run_answer

FIXED = sorted(IAC_CHANGE.enforced_in_advisory_mode)
ADDED = "ILT.IAC.CHANGE.CUSTOM.A_CHECK_THE_SERVER_ADDED"


def _build_answer(**settings: Any) -> dict[str, Any]:
    answer = run_answer(stage="plan")
    answer["run_settings"].update(
        type="build",
        stack_id=None,
        scanner_pin_digest=None,
        environment_key=None,
        application_key="api",
        scanner_check_mapping=None,
        expected_stages=["plan"],
        allowed_pipeline_definitions=[],
        checks_enforced_in_advisory_mode=[],
        exceptions_approved_by_the_run_starter=None,
        change_author_approvals=None,
    )
    answer["run_settings"]["policy"]["is_production"] = None
    answer["run_settings"].update(settings)
    answer["served_exceptions"] = None
    return answer


def test_the_served_list_is_read_and_kept_by_a_served_run() -> None:
    answer = run_answer()
    answer["run_settings"]["checks_enforced_in_advisory_mode"] = sorted([ADDED, *FIXED])
    served = served_change_run(
        RunTokenResponse.model_validate(answer), scans_read_by=IAC_CHANGE, scanner_check_mapping=None
    )
    assert served.checks_enforced_in_advisory_mode == tuple(sorted([ADDED, *FIXED]))


def test_an_image_build_run_keeps_its_served_list() -> None:
    answer = _build_answer(checks_enforced_in_advisory_mode=[ADDED])
    assert served_build(RunTokenResponse.model_validate(answer), None).checks_enforced_in_advisory_mode == (ADDED,)


def test_settings_without_the_list_are_refused() -> None:
    answer = run_answer()
    del answer["run_settings"]["checks_enforced_in_advisory_mode"]
    with pytest.raises(ValidationError, match="checks_enforced_in_advisory_mode"):
        RunTokenResponse.model_validate(answer)


def test_a_list_that_is_not_sorted_is_refused() -> None:
    answer = run_answer()
    answer["run_settings"]["checks_enforced_in_advisory_mode"] = [ADDED, *FIXED][::-1]
    with pytest.raises(ValidationError, match="sorted by id with no id twice"):
        RunTokenResponse.model_validate(answer)


def test_a_list_that_names_an_id_twice_is_refused() -> None:
    answer = run_answer()
    answer["run_settings"]["checks_enforced_in_advisory_mode"] = sorted([*FIXED, *FIXED])
    with pytest.raises(ValidationError, match="sorted by id with no id twice"):
        RunTokenResponse.model_validate(answer)


def test_a_list_that_leaves_out_a_check_the_activity_always_enforces_is_refused() -> None:
    answer = run_answer()
    answer["run_settings"]["checks_enforced_in_advisory_mode"] = []
    with pytest.raises(ValidationError, match=f"{FIXED[0]} is missing"):
        RunTokenResponse.model_validate(answer)


@pytest.mark.parametrize("setting", ["recorded", "refused"])
def test_a_run_that_applies_served_exceptions_keeps_the_setting_for_them(setting: str) -> None:
    answer = run_answer()
    answer["run_settings"]["exceptions_approved_by_the_run_starter"] = setting
    parsed = RunTokenResponse.model_validate(answer)
    assert parsed.run_settings.exceptions_approved_by_the_run_starter == setting


def test_a_run_that_applies_served_exceptions_without_the_setting_is_refused() -> None:
    answer = run_answer()
    answer["run_settings"]["exceptions_approved_by_the_run_starter"] = None
    with pytest.raises(ValidationError, match="exceptions_approved_by_the_run_starter is set exactly when"):
        RunTokenResponse.model_validate(answer)


def test_an_image_build_run_that_names_the_setting_is_refused() -> None:
    answer = _build_answer(exceptions_approved_by_the_run_starter="recorded")
    with pytest.raises(ValidationError, match="exceptions_approved_by_the_run_starter is set exactly when"):
        RunTokenResponse.model_validate(answer)


def test_settings_without_the_exception_setting_are_refused() -> None:
    answer = run_answer()
    del answer["run_settings"]["exceptions_approved_by_the_run_starter"]
    with pytest.raises(ValidationError, match="exceptions_approved_by_the_run_starter"):
        RunTokenResponse.model_validate(answer)


@pytest.mark.parametrize("setting", ["not_counted", "counted_by_policy"])
def test_a_run_whose_pre_deploy_stage_reads_approvals_keeps_the_setting_for_author_approvals(setting: str) -> None:
    answer = run_answer()
    answer["run_settings"]["change_author_approvals"] = setting
    parsed = RunTokenResponse.model_validate(answer)
    assert parsed.run_settings.change_author_approvals == setting


def test_a_run_whose_pre_deploy_stage_reads_approvals_without_the_setting_is_refused() -> None:
    answer = run_answer()
    answer["run_settings"]["change_author_approvals"] = None
    with pytest.raises(ValidationError, match="change_author_approvals is set exactly when"):
        RunTokenResponse.model_validate(answer)


def test_an_image_build_run_that_names_the_author_approval_setting_is_refused() -> None:
    answer = _build_answer(change_author_approvals="not_counted")
    with pytest.raises(ValidationError, match="change_author_approvals is set exactly when"):
        RunTokenResponse.model_validate(answer)


def test_settings_without_the_author_approval_setting_are_refused() -> None:
    answer = run_answer()
    del answer["run_settings"]["change_author_approvals"]
    with pytest.raises(ValidationError, match="change_author_approvals"):
        RunTokenResponse.model_validate(answer)


def test_settings_with_another_author_approval_value_are_refused() -> None:
    answer = run_answer()
    answer["run_settings"]["change_author_approvals"] = "recorded"
    with pytest.raises(ValidationError, match="change_author_approvals"):
        RunTokenResponse.model_validate(answer)
