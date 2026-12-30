"""The scanner check mapping a run's settings name: set for a run of a stack, and null for every other run."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from iltero.cloud.models.runs import RunTokenResponse
from tests.unit.cloud.conftest import DEPLOY_AGE_LIMIT, PINNED_MAPPING, run_answer, served_exceptions_for


def _deploy_settings(**changes: Any) -> dict[str, Any]:
    """A run answer whose settings are an image deploy run's: an application in an environment, and no stack."""
    answer = run_answer(stage="pre_deploy")
    settings = answer["run_settings"]
    settings.update(
        stack_id=None, scanner_pin_digest=None, application_key="api", expected_stages=["pre_deploy", "post_deploy"]
    )
    settings["vulnerability_database_age_limit"] = dict(DEPLOY_AGE_LIMIT)
    settings.update(changes)
    answer["served_exceptions"] = served_exceptions_for(answer)
    return answer


def test_the_settings_of_a_run_of_a_stack_that_name_no_scanner_check_mapping_are_refused() -> None:
    answer = run_answer()
    answer["run_settings"]["scanner_check_mapping"] = None
    with pytest.raises(ValidationError, match="scanner_check_mapping is set for a run of a stack"):
        RunTokenResponse.model_validate(answer)


def test_the_settings_of_an_image_run_that_name_a_scanner_check_mapping_are_refused() -> None:
    answer = _deploy_settings(scanner_check_mapping=dict(PINNED_MAPPING))
    with pytest.raises(ValidationError, match="null for a build run and an image deploy run"):
        RunTokenResponse.model_validate(answer)


def test_run_settings_without_a_scanner_check_mapping_field_are_refused() -> None:
    answer = run_answer()
    del answer["run_settings"]["scanner_check_mapping"]
    with pytest.raises(ValidationError, match="scanner_check_mapping"):
        RunTokenResponse.model_validate(answer)


@pytest.mark.parametrize("key_id", ["Upper-Case", "-leading-dash", "a" * 129, "eyJh.eyJp.c2ln"])
def test_a_pinned_mapping_whose_key_id_is_not_a_trusted_key_s_form_is_refused(key_id: str) -> None:
    answer = run_answer()
    answer["run_settings"]["scanner_check_mapping"]["key_id"] = key_id
    with pytest.raises(ValidationError, match="key_id"):
        RunTokenResponse.model_validate(answer)
