"""Getting a run token for a stage: what is sent, and what the answer must match."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest
from iltero_schemas.change_types import IAC_CHANGE, IMAGE_BUILD, IMAGE_DEPLOY
from iltero_schemas.change_types.common.activity import Activity
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.vectors.paths import VECTORS
from pydantic import ValidationError

from iltero.cloud.credentials import IdentityToken
from iltero.cloud.models.run_settings import activity_of_a_run
from iltero.cloud.models.runs import (
    BuildRunTokenRequest,
    DeployRunTokenRequest,
    RunTokenAnswer,
    RunTokenRequest,
    RunTokenResponse,
    StageNotExpectedResponse,
)
from iltero.cloud.runs.token import ask_for_run_token, deploy_token_request, run_token, stage_of_a_run, token_request
from iltero.cloud.session import served_change_run, served_scanner_requirements
from iltero.cloud.transport_errors import ServerDefectError
from iltero.core.exceptions import IntegrityError, UsageError
from iltero.core.logging import get_sensitive_filter
from tests.unit.cloud.conftest import (
    DEPLOY_AGE_LIMIT,
    IDENTITY_TOKEN_VALUE,
    RUN_ID,
    RUN_TOKEN_VALUE,
    STACK_ID,
    Recorder,
    json_response,
    not_expected_answer,
    run_answer,
    run_terms,
    served_exceptions_for,
)


class TestRunToken:
    def test_the_request_names_the_stack_the_environment_the_unit_and_the_stage(
        self, identity_token: IdentityToken
    ) -> None:
        recorder = Recorder(json_response(200, run_answer(stage="pre_deploy")))
        answer = run_token(
            recorder.transport(),
            identity_token,
            token_request(stack_id=STACK_ID, environment="production", unit="root", stage="pre_deploy"),
        )
        request = recorder.requests[0]
        assert (request.method, request.url.path) == ("POST", "/v1/runs/tokens")
        assert json.loads(request.content) == {
            "stack_id": STACK_ID,
            "environment_key": "production",
            "unit": "root",
            "stage": "pre_deploy",
        }
        assert request.headers["Authorization"] == f"Bearer {IDENTITY_TOKEN_VALUE}"
        assert (answer.run_id, answer.opened) == (RUN_ID, True)

    def test_an_answer_that_joined_a_run_another_job_opened_says_so(self, identity_token: IdentityToken) -> None:
        recorder = Recorder(json_response(200, run_answer(opened=False)))
        answer = run_token(
            recorder.transport(),
            identity_token,
            token_request(stack_id=STACK_ID, environment="production", unit="root", stage="plan"),
        )
        assert answer.opened is False

    def test_an_answer_for_another_stack_is_refused(self, identity_token: IdentityToken) -> None:
        answer = run_answer()
        answer["run_settings"]["stack_id"] = "1" * 8 + STACK_ID[8:]
        recorder = Recorder(json_response(200, answer))
        with pytest.raises(IntegrityError, match="a different run or stage from the one the CLI asked for"):
            run_token(
                recorder.transport(),
                identity_token,
                token_request(stack_id=STACK_ID, environment="production", unit="root", stage="plan"),
            )

    def test_an_answer_for_another_environment_is_refused(self, identity_token: IdentityToken) -> None:
        recorder = Recorder(json_response(200, run_answer()))
        with pytest.raises(IntegrityError, match="a different run or stage from the one the CLI asked for"):
            run_token(
                recorder.transport(),
                identity_token,
                token_request(stack_id=STACK_ID, environment="staging", unit="root", stage="plan"),
            )

    def test_an_answer_for_another_stage_is_refused(self, identity_token: IdentityToken) -> None:
        recorder = Recorder(json_response(200, run_answer(stage="pre_deploy")))
        with pytest.raises(IntegrityError, match="a different run or stage from the one the CLI asked for"):
            run_token(
                recorder.transport(),
                identity_token,
                token_request(stack_id=STACK_ID, environment="production", unit="root", stage="plan"),
            )

    def test_an_environment_the_server_cannot_accept_is_refused_before_any_request(
        self, identity_token: IdentityToken
    ) -> None:
        recorder = Recorder()
        with pytest.raises(UsageError):
            run_token(
                recorder.transport(),
                identity_token,
                token_request(stack_id=STACK_ID, environment="Prod Env", unit="root", stage="plan"),
            )
        assert recorder.requests == []

    def test_a_unit_name_the_server_cannot_accept_is_refused_before_any_request(
        self, identity_token: IdentityToken
    ) -> None:
        recorder = Recorder()
        with pytest.raises(UsageError, match="The CLI cannot request the run token"):
            run_token(
                recorder.transport(),
                identity_token,
                token_request(stack_id=STACK_ID, environment="production", unit="Network", stage="plan"),
            )
        assert recorder.requests == []

    def test_an_answer_without_a_run_token_is_refused(self, identity_token: IdentityToken) -> None:
        recorder = Recorder(json_response(200, run_terms()))
        with pytest.raises(ServerDefectError):
            run_token(
                recorder.transport(),
                identity_token,
                token_request(stack_id=STACK_ID, environment="production", unit="root", stage="plan"),
            )

    def test_the_run_token_is_registered_with_the_log_filter(self, identity_token: IdentityToken) -> None:
        recorder = Recorder(json_response(200, run_answer()))
        run_token(
            recorder.transport(),
            identity_token,
            token_request(stack_id=STACK_ID, environment="production", unit="root", stage="plan"),
        )
        assert RUN_TOKEN_VALUE not in get_sensitive_filter().redact(f"token {RUN_TOKEN_VALUE}")

    def test_the_run_token_of_a_refused_answer_is_registered_too(self, identity_token: IdentityToken) -> None:
        """The token is registered before the answer is checked, so an error that names it never shows it."""
        recorder = Recorder(json_response(200, run_answer()))
        with pytest.raises(IntegrityError):
            run_token(
                recorder.transport(),
                identity_token,
                token_request(stack_id=STACK_ID, environment="staging", unit="root", stage="plan"),
            )
        assert RUN_TOKEN_VALUE not in get_sensitive_filter().redact(RUN_TOKEN_VALUE)


@pytest.mark.parametrize(
    "stages",
    [
        ["plan", "pre_deploy", "post_deploy"],
        ["plan", "pre_deploy", "post_deploy", "post_verify"],
        ["plan", "post_deploy"],
        ["plan", "post_deploy", "post_verify"],
    ],
    ids=["without the reading back", "with the reading back", "without the approval", "without the approval, reading"],
)
def test_run_settings_expect_the_stages_the_environment_policy_does_not_leave_out(stages: list[str]) -> None:
    """Outside production, the environment's policy may leave out the approval stage and the reading back, and no
    other stage."""
    answer = run_answer()
    answer["run_settings"]["policy"]["is_production"] = False
    answer["run_settings"]["expected_stages"] = stages
    assert RunTokenResponse.model_validate(answer).run_settings.expected_stages == stages


@pytest.mark.parametrize(
    "stages", [["plan", "post_deploy"], ["plan", "post_deploy", "post_verify"]], ids=["no reading", "reading"]
)
def test_run_settings_of_a_production_stack_run_without_the_approval_stage_are_refused(stages: list[str]) -> None:
    """A production change always passes the approval gate before the apply."""
    answer = run_answer()
    assert answer["run_settings"]["policy"]["is_production"] is True
    answer["run_settings"]["expected_stages"] = stages
    with pytest.raises(ValidationError, match="a stack run for a production environment expects the pre_deploy stage"):
        RunTokenResponse.model_validate(answer)


@pytest.mark.parametrize(
    "stages",
    [
        ["pre_deploy", "post_deploy"],
        ["plan", "pre_deploy"],
        ["post_deploy", "pre_deploy", "plan"],
        ["plan", "pre_deploy", "post_deploy", "post_verify", "post_verify"],
        [],
    ],
    ids=["plan missing", "post-deploy missing", "out of order", "twice", "none"],
)
def test_run_settings_with_any_other_stages_are_refused(stages: list[str]) -> None:
    answer = run_answer()
    answer["run_settings"]["expected_stages"] = stages
    with pytest.raises(
        ValidationError,
        match="a stack run's expected_stages must be plan, pre_deploy, post_deploy, post_verify in that order; only "
        "the environment's policy may leave out pre_deploy, post_verify",
    ):
        RunTokenResponse.model_validate(answer)


def test_an_answer_for_a_stage_the_run_does_not_expect_is_refused(identity_token: IdentityToken) -> None:
    answer = run_answer(stage="post_verify")
    answer["run_settings"]["expected_stages"] = ["plan", "pre_deploy", "post_deploy"]
    recorder = Recorder(json_response(200, answer))
    request = token_request(stack_id=STACK_ID, environment="production", unit="root", stage="post_verify")
    with pytest.raises(IntegrityError, match="post-verify stage, which its run does not expect"):
        run_token(recorder.transport(), identity_token, request)


_NAMES_ITS_ENVIRONMENT = "a change run names its environment and whether that environment is production"


@pytest.mark.parametrize(
    ("changes", "is_production"),
    [({"environment_key": None}, True), ({}, None)],
    ids=["no environment", "no production flag"],
)
def test_stack_run_settings_that_do_not_name_the_environment_or_whether_it_is_production_are_refused(
    changes: dict[str, Any], is_production: bool | None
) -> None:
    answer = run_answer()
    answer["run_settings"].update(changes)
    answer["run_settings"]["policy"]["is_production"] = is_production
    with pytest.raises(ValidationError, match=_NAMES_ITS_ENVIRONMENT):
        RunTokenResponse.model_validate(answer)


def test_change_run_settings_that_name_neither_a_stack_nor_an_application_are_refused() -> None:
    answer = run_answer()
    answer["run_settings"] |= {"stack_id": None, "scanner_pin_digest": None, "scanner_check_mapping": None}
    with pytest.raises(ValidationError, match="exactly one of its stack and its application"):
        RunTokenResponse.model_validate(answer)


def _build_settings(**changes: Any) -> dict[str, Any]:
    """A run answer whose settings are a build run's: an application, no stack, no environment, plan only."""
    answer = run_answer()
    settings = answer["run_settings"]
    settings.update(
        type="build",
        stack_id=None,
        scanner_pin_digest=None,
        environment_key=None,
        application_key="api",
        expected_stages=["plan"],
    )
    settings["scanner_check_mapping"] = None
    settings["checks_enforced_in_advisory_mode"] = []
    settings["exceptions_approved_by_the_run_starter"] = None
    settings["change_author_approvals"] = None
    settings["policy"]["is_production"] = None
    settings.update(changes)
    # A build run is served no exceptions.
    answer["served_exceptions"] = None
    return answer


def test_the_settings_of_a_build_run_name_its_application_and_the_plan_stage_only() -> None:
    settings = RunTokenResponse.model_validate(_build_settings()).run_settings
    assert (settings.type, settings.application_key, settings.stack_id, settings.expected_stages) == (
        "build",
        "api",
        None,
        ["plan"],
    )


@pytest.mark.parametrize(
    ("changes", "match"),
    [
        ({"stack_id": STACK_ID}, "a build run names its application, and no stack or environment"),
        ({"application_key": None}, "a build run names its application, and no stack or environment"),
        ({"expected_stages": ["plan", "pre_deploy", "post_deploy"]}, "only these stages"),
        ({"type": "change"}, _NAMES_ITS_ENVIRONMENT),
    ],
    ids=["a stack", "no application", "deployment stages", "called a change run"],
)
def test_build_run_settings_that_mix_in_a_change_run_s_fields_are_refused(changes: dict[str, Any], match: str) -> None:
    with pytest.raises(ValidationError, match=match):
        RunTokenResponse.model_validate(_build_settings(**changes))


def test_build_run_settings_that_say_whether_the_environment_is_production_are_refused() -> None:
    answer = _build_settings()
    answer["run_settings"]["policy"]["is_production"] = False
    with pytest.raises(ValidationError, match="is_production is null for a build run"):
        RunTokenResponse.model_validate(answer)


_ALLOWED = {"repository": "acme/pipelines", "path": ".github/workflows/deploy.yml", "ref": "main", "commit": None}


def test_run_settings_name_the_pipeline_definitions_the_environment_allows() -> None:
    answer = run_answer()
    answer["run_settings"]["allowed_pipeline_definitions"] = [_ALLOWED]
    parsed = RunTokenResponse.model_validate(answer)
    assert [entry.model_dump() for entry in parsed.run_settings.allowed_pipeline_definitions] == [_ALLOWED]


def test_run_settings_without_the_allowed_pipeline_definitions_are_refused() -> None:
    answer = run_answer()
    del answer["run_settings"]["allowed_pipeline_definitions"]
    with pytest.raises(ValidationError, match="allowed_pipeline_definitions"):
        RunTokenResponse.model_validate(answer)


def test_run_settings_that_list_a_pipeline_definition_twice_are_refused() -> None:
    answer = run_answer()
    answer["run_settings"]["allowed_pipeline_definitions"] = [_ALLOWED, _ALLOWED]
    with pytest.raises(ValidationError, match="sorted by repository, path, Git reference and commit"):
        RunTokenResponse.model_validate(answer)


def test_build_run_settings_that_allow_pipeline_definitions_are_refused() -> None:
    answer = _build_settings()
    answer["run_settings"]["allowed_pipeline_definitions"] = [_ALLOWED]
    with pytest.raises(ValidationError, match="allowed_pipeline_definitions is empty for a build run"):
        RunTokenResponse.model_validate(answer)


def test_change_run_settings_that_name_a_stack_and_an_application_are_refused() -> None:
    answer = run_answer()
    answer["run_settings"]["application_key"] = "api"
    with pytest.raises(ValidationError, match="exactly one of its stack and its application"):
        RunTokenResponse.model_validate(answer)


def _deploy_settings(**changes: Any) -> dict[str, Any]:
    """A run answer whose settings are an image deploy run's: an application in an environment, and no stack."""
    answer = run_answer(stage="pre_deploy")
    settings = answer["run_settings"]
    settings.update(
        stack_id=None, scanner_pin_digest=None, application_key="api", expected_stages=["pre_deploy", "post_deploy"]
    )
    settings["scanner_check_mapping"] = None
    settings["vulnerability_database_age_limit"] = dict(DEPLOY_AGE_LIMIT)
    settings.update(changes)
    answer["served_exceptions"] = served_exceptions_for(answer)
    return answer


@pytest.mark.parametrize(
    "stages", [["pre_deploy", "post_deploy"], ["pre_deploy", "post_deploy", "post_verify"]], ids=["two", "three"]
)
def test_the_settings_of_an_image_deploy_run_name_its_application_and_environment_and_no_plan(
    stages: list[str],
) -> None:
    settings = RunTokenResponse.model_validate(_deploy_settings(expected_stages=stages)).run_settings
    assert (settings.type, settings.application_key, settings.environment_key, settings.stack_id) == (
        "change",
        "api",
        "production",
        None,
    )
    assert settings.expected_stages == stages


@pytest.mark.parametrize(
    "stages",
    [["plan", "pre_deploy", "post_deploy"], ["post_deploy"], ["post_deploy", "pre_deploy"], []],
    ids=["the plan", "no pre-deploy", "out of order", "none"],
)
def test_image_deploy_run_settings_with_other_stages_are_refused(stages: list[str]) -> None:
    with pytest.raises(ValidationError, match="an image deploy run's expected_stages must be pre_deploy"):
        RunTokenResponse.model_validate(_deploy_settings(expected_stages=stages))


def test_image_deploy_run_settings_without_the_production_flag_are_refused() -> None:
    answer = _deploy_settings()
    answer["run_settings"]["policy"]["is_production"] = None
    with pytest.raises(ValidationError, match=_NAMES_ITS_ENVIRONMENT):
        RunTokenResponse.model_validate(answer)


def test_an_image_deploy_run_token_request_names_the_application_the_environment_and_a_deployment_stage() -> None:
    body = {"application_key": "api", "environment_key": "production", "stage": "post_deploy"}
    request = RunTokenRequest.model_validate(body)
    assert isinstance(request.root, DeployRunTokenRequest)
    assert request.model_dump(mode="json") == body
    assert request.names() == (None, "production", "api")
    for refused in ({**body, "stage": "plan"}, {**body, "stack_id": STACK_ID}):
        with pytest.raises(ValidationError):
            RunTokenRequest.model_validate(refused)


def test_an_answer_for_the_image_deploy_run_a_request_names_is_accepted(identity_token: IdentityToken) -> None:
    recorder = Recorder(json_response(200, _deploy_settings()))
    request = RunTokenRequest.model_validate(
        {"application_key": "api", "environment_key": "production", "stage": "pre_deploy"}
    )
    assert run_token(recorder.transport(), identity_token, request).run_settings.application_key == "api"


def test_an_answer_for_another_environment_to_an_image_deploy_run_s_request_is_refused(
    identity_token: IdentityToken,
) -> None:
    recorder = Recorder(json_response(200, _deploy_settings(environment_key="staging")))
    request = RunTokenRequest.model_validate(
        {"application_key": "api", "environment_key": "production", "stage": "pre_deploy"}
    )
    with pytest.raises(IntegrityError, match="a different run or stage from the one the CLI asked for"):
        run_token(recorder.transport(), identity_token, request)


def test_a_build_run_token_request_names_the_application_and_the_plan_stage_only() -> None:
    request = RunTokenRequest.model_validate({"application_key": "api", "stage": "plan"})
    assert isinstance(request.root, BuildRunTokenRequest)
    assert request.model_dump(mode="json") == {"application_key": "api", "stage": "plan"}
    for refused in (
        {"application_key": "api", "stage": "pre_deploy"},
        {"application_key": "api", "stack_id": STACK_ID, "environment_key": "production", "stage": "plan"},
        {"stage": "plan"},
    ):
        with pytest.raises(ValidationError):
            RunTokenRequest.model_validate(refused)


def test_an_answer_with_a_build_run_s_settings_to_a_change_run_s_request_is_refused(
    identity_token: IdentityToken,
) -> None:
    recorder = Recorder(json_response(200, _build_settings()))
    with pytest.raises(IntegrityError, match="a different run or stage from the one the CLI asked for"):
        run_token(
            recorder.transport(),
            identity_token,
            token_request(stack_id=STACK_ID, environment="production", unit="root", stage="plan"),
        )


@pytest.mark.parametrize(
    "key", ["Api", "-api", "a" * 51, ""], ids=["upper case", "leading hyphen", "too long", "empty"]
)
def test_an_application_key_the_server_never_stores_is_refused(key: str) -> None:
    with pytest.raises(ValidationError, match="application_key"):
        RunTokenRequest.model_validate({"application_key": key, "stage": "plan"})


def test_an_answer_for_another_application_to_a_build_run_s_request_is_refused(identity_token: IdentityToken) -> None:
    recorder = Recorder(json_response(200, _build_settings(application_key="worker")))
    request = RunTokenRequest.model_validate({"application_key": "api", "stage": "plan"})
    with pytest.raises(IntegrityError, match="a different run or stage from the one the CLI asked for"):
        run_token(recorder.transport(), identity_token, request)


def test_an_answer_for_the_application_a_build_run_s_request_names_is_accepted(identity_token: IdentityToken) -> None:
    recorder = Recorder(json_response(200, _build_settings()))
    request = RunTokenRequest.model_validate({"application_key": "api", "stage": "plan"})
    assert run_token(recorder.transport(), identity_token, request).run_settings.application_key == "api"


def test_image_deploy_run_settings_called_a_build_run_are_refused() -> None:
    with pytest.raises(ValidationError, match="a build run names its application, and no stack or environment"):
        RunTokenResponse.model_validate(_deploy_settings(type="build"))


def test_an_image_deploy_run_s_answer_to_a_build_run_s_request_for_the_same_application_is_refused(
    identity_token: IdentityToken,
) -> None:
    # The answer is for a stage of the deploy run, so only the request check can refuse it.
    deploy = _deploy_settings()
    recorder = Recorder(json_response(200, deploy))
    request = RunTokenRequest.model_validate({"application_key": "api", "stage": "plan"})
    with pytest.raises(IntegrityError, match="a different run or stage from the one the CLI asked for"):
        run_token(recorder.transport(), identity_token, request)


def test_a_build_run_s_answer_to_an_image_deploy_run_s_request_for_the_same_application_is_refused(
    identity_token: IdentityToken,
) -> None:
    # The answer is for the build run's plan stage, so only the request check can refuse it.
    build = _build_settings()
    recorder = Recorder(json_response(200, build))
    request = RunTokenRequest.model_validate(
        {"application_key": "api", "environment_key": "production", "stage": "pre_deploy"}
    )
    with pytest.raises(IntegrityError, match="a different run or stage from the one the CLI asked for"):
        run_token(recorder.transport(), identity_token, request)


def test_a_deploy_token_request_names_the_application_the_environment_and_the_stage() -> None:
    request = deploy_token_request(application="api", environment="production", stage=Stage.POST_VERIFY)
    assert isinstance(request.root, DeployRunTokenRequest)
    assert request.model_dump(mode="json") == {
        "application_key": "api",
        "environment_key": "production",
        "stage": "post_verify",
    }


def test_a_deploy_token_request_for_the_plan_stage_is_a_usage_error() -> None:
    with pytest.raises(UsageError, match="An image deploy run has no plan stage"):
        deploy_token_request(application="api", environment="production", stage=Stage.PLAN)


def test_a_deploy_token_request_for_a_key_the_server_cannot_accept_is_a_usage_error() -> None:
    with pytest.raises(UsageError, match="The CLI cannot request the run token"):
        deploy_token_request(application="API", environment="production", stage=Stage.PRE_DEPLOY)


def test_a_stage_of_a_run_the_server_opened_is_named_as_the_server_names_it() -> None:
    assert [stage_of_a_run(stage) for stage in Stage] == [stage.value for stage in Stage]


def _served_exception(environment: str = "production") -> dict[str, Any]:
    """A served exception from the contract's vectors, for ``environment``."""
    document = json.loads(VECTORS.joinpath("served_exceptions", "plan.json").read_text(encoding="utf-8"))
    exception: dict[str, Any] = document["spec"]["exceptions"][0]
    exception["scope"]["environment"] = environment
    return exception


def test_the_plan_stage_of_a_run_of_a_stack_is_served_the_run_s_exceptions() -> None:
    answer = run_answer()
    answer["served_exceptions"] = served_exceptions_for(answer, _served_exception())
    served = RunTokenResponse.model_validate(answer).served_exceptions
    assert served is not None and [exception.id for exception in served.spec.exceptions] == ["exc_0001"]


def test_a_plan_stage_answer_of_a_run_of_a_stack_that_serves_no_exceptions_document_is_refused() -> None:
    with pytest.raises(ValidationError, match="holds no exceptions document"):
        RunTokenResponse.model_validate(run_answer(served_exceptions=None))


def test_exceptions_served_to_any_other_stage_are_refused() -> None:
    plan = run_answer()
    with pytest.raises(ValidationError, match="its run's activity applies none at this stage"):
        RunTokenResponse.model_validate(run_answer(stage="pre_deploy", served_exceptions=served_exceptions_for(plan)))


def _findings_exception() -> dict[str, Any]:
    """A served exception about the findings of a deployed build, from the contract's vectors, for production."""
    document = json.loads(VECTORS.joinpath("served_exceptions", "pre_deploy.json").read_text(encoding="utf-8"))
    exception: dict[str, Any] = document["spec"]["exceptions"][0]
    return exception


def test_the_pre_deploy_stage_of_an_image_deploy_run_is_served_the_run_s_exceptions() -> None:
    answer = _deploy_settings()
    answer["served_exceptions"] = served_exceptions_for(answer, _findings_exception())
    served = RunTokenResponse.model_validate(answer).served_exceptions
    assert served is not None and [exception.id for exception in served.spec.exceptions] == ["exc_0101"]


def test_a_pre_deploy_answer_of_an_image_deploy_run_that_serves_no_exceptions_document_is_refused() -> None:
    answer = _deploy_settings()
    answer["served_exceptions"] = None
    with pytest.raises(ValidationError, match="the pre_deploy stage holds no exceptions document"):
        RunTokenResponse.model_validate(answer)


def test_exceptions_served_to_a_build_run_are_refused() -> None:
    answer = _build_settings()
    answer["served_exceptions"] = served_exceptions_for(run_answer())
    answer["served_exceptions"]["metadata"]["stage"] = "plan"
    with pytest.raises(ValidationError, match="its run's activity applies none at this stage"):
        RunTokenResponse.model_validate(answer)


def test_an_exception_about_findings_served_to_a_run_of_a_stack_is_refused() -> None:
    answer = run_answer()
    answer["served_exceptions"] = served_exceptions_for(answer, _findings_exception())
    with pytest.raises(ValidationError, match="of a kind this run's activity does not apply"):
        RunTokenResponse.model_validate(answer)


def test_an_exception_about_resources_served_to_an_image_deploy_run_is_refused() -> None:
    answer = _deploy_settings()
    answer["served_exceptions"] = served_exceptions_for(answer, _served_exception())
    with pytest.raises(ValidationError, match="of a kind this run's activity does not apply"):
        RunTokenResponse.model_validate(answer)


def test_an_image_deploy_run_s_settings_name_the_database_age_limit() -> None:
    limit = RunTokenResponse.model_validate(_deploy_settings()).run_settings.vulnerability_database_age_limit
    assert limit is not None and (limit.days, limit.source, limit.policy_version) == (7, "server_default", None)


@pytest.mark.parametrize(
    "answer",
    [
        pytest.param(lambda: _deploy_settings(vulnerability_database_age_limit=None), id="image deploy run without"),
        pytest.param(
            lambda: (
                run_answer()
                | {
                    "run_settings": run_answer()["run_settings"]
                    | {"vulnerability_database_age_limit": dict(DEPLOY_AGE_LIMIT)}
                }
            ),
            id="run of a stack with",
        ),
        pytest.param(
            lambda: _build_settings(vulnerability_database_age_limit=dict(DEPLOY_AGE_LIMIT)),
            id="build run with no database",
        ),
    ],
)
def test_a_database_age_limit_on_a_run_that_measures_no_database_or_missing_from_a_deploy_run_is_refused(
    answer: Callable[[], dict[str, Any]],
) -> None:
    with pytest.raises(ValidationError, match="vulnerability_database_age_limit is set for an image deploy run"):
        RunTokenResponse.model_validate(answer())


def test_exceptions_served_to_another_run_are_refused() -> None:
    answer = run_answer()
    answer["served_exceptions"]["metadata"]["run_id"] = "1" * 8 + RUN_ID[8:]
    with pytest.raises(ValidationError, match="another run or stage"):
        RunTokenResponse.model_validate(answer)


def test_an_exception_served_for_another_environment_than_the_run_s_is_refused() -> None:
    answer = run_answer()
    answer["served_exceptions"] = served_exceptions_for(answer, _served_exception("staging"))
    with pytest.raises(ValidationError, match="another environment than the run's"):
        RunTokenResponse.model_validate(answer)


def _answer_whose_exception_is_approved_by(approver: str, setting: str) -> dict[str, Any]:
    """A plan-stage answer under ``setting``, whose one served exception names ``approver`` for its approver."""
    exception = _served_exception()
    exception["approver_and_run_starter"] = approver
    answer = run_answer()
    answer["run_settings"]["exceptions_approved_by_the_run_starter"] = setting
    answer["served_exceptions"] = served_exceptions_for(answer, exception)
    return answer


@pytest.mark.parametrize("approver", ["same_user", "could_not_tell"])
def test_an_exception_approved_by_the_run_starter_is_refused_when_the_settings_refuse_it(approver: str) -> None:
    answer = _answer_whose_exception_is_approved_by(approver, "refused")
    with pytest.raises(ValidationError, match="settings refuse an exception approved by the person who started"):
        RunTokenResponse.model_validate(answer)


@pytest.mark.parametrize(("approver", "setting"), [("same_user", "recorded"), ("different_users", "refused")])
def test_an_exception_the_settings_do_not_refuse_is_kept(approver: str, setting: str) -> None:
    answer = _answer_whose_exception_is_approved_by(approver, setting)
    assert RunTokenResponse.model_validate(answer).served_exceptions is not None


def _with_requirements(*groups: list[str]) -> dict[str, Any]:
    answer = run_answer()
    answer["run_settings"]["scanner_requirements"] = [{"any_of": group} for group in groups]
    return answer


def test_run_settings_with_scanner_requirements_out_of_order_are_refused() -> None:
    with pytest.raises(ValidationError, match="sorted by their members"):
        RunTokenResponse.model_validate(_with_requirements(["trivy"], ["checkov"]))


def test_run_settings_may_name_a_scanner_in_several_requirements() -> None:
    answer = RunTokenResponse.model_validate(_with_requirements(["checkov"], ["checkov", "trivy"]))
    assert [group.any_of for group in answer.run_settings.scanner_requirements] == [["checkov"], ["checkov", "trivy"]]


def test_run_settings_that_name_a_group_of_scanners_twice_are_refused() -> None:
    with pytest.raises(ValidationError, match="name each group once"):
        RunTokenResponse.model_validate(_with_requirements(["checkov", "trivy"], ["checkov", "trivy"]))


def test_run_settings_without_scanner_requirements_are_refused() -> None:
    answer = run_answer()
    del answer["run_settings"]["scanner_requirements"]
    with pytest.raises(ValidationError, match="scanner_requirements"):
        RunTokenResponse.model_validate(answer)


def test_an_iac_run_keeps_the_scanner_groups_its_settings_require() -> None:
    """The CLI runs the pinned scanners on an IaC plan, so an IaC run takes the groups as the server sent them."""
    answer = RunTokenResponse.model_validate(_with_requirements(["checkov", "trivy"]))
    served = served_change_run(answer, scans_read_by=IAC_CHANGE, scanner_check_mapping=None)
    assert served.scanner_requirements == (frozenset({"checkov", "trivy"}),)


@pytest.mark.parametrize("group", [["grype"], ["checkov", "grype"]], ids=["an image scanner", "beside an iac one"])
def test_an_iac_run_whose_settings_require_an_image_scanner_is_refused_as_a_server_answer_that_breaks_the_contract(
    group: list[str],
) -> None:
    """A plan stage runs only the scanners an IaC change may name, so a group naming another breaks the contract."""
    answer = RunTokenResponse.model_validate(_with_requirements(group))
    with pytest.raises(IntegrityError, match="name only scanners of its activity: checkov, trivy"):
        served_change_run(answer, scans_read_by=IAC_CHANGE, scanner_check_mapping=None)


def test_a_deployment_takes_the_image_scanners_its_run_requires_of_the_build_and_refuses_another() -> None:
    """An image deployment runs no scanner. Its checks read the scans of the build it deploys."""
    answer = RunTokenResponse.model_validate(_with_requirements(["grype", "trivy"]))
    settings = answer.run_settings
    assert served_scanner_requirements(settings, scans_read_by=IMAGE_DEPLOY) == (frozenset({"grype", "trivy"}),)
    refused = RunTokenResponse.model_validate(_with_requirements(["checkov"])).run_settings
    with pytest.raises(IntegrityError, match="name only scanners of its activity: grype, trivy"):
        served_scanner_requirements(refused, scans_read_by=IMAGE_DEPLOY)


class TestStageNotExpected:
    """The server's answer that the run does not expect the stage a job asked for. It carries no token."""

    def _parse(self, **changes: Any) -> StageNotExpectedResponse:
        answer = RunTokenAnswer.model_validate(not_expected_answer(**changes)).root
        assert isinstance(answer, StageNotExpectedResponse)
        return answer

    def test_a_valid_answer_parses_by_its_kind(self) -> None:
        answer = self._parse()
        assert (answer.stage, answer.expected_stages) == ("pre_deploy", ["plan", "post_deploy", "post_verify"])
        assert isinstance(RunTokenAnswer.model_validate(run_answer()).root, RunTokenResponse)

    @pytest.mark.parametrize(
        "changes",
        [
            {"kind": "StageMissing"},
            {"stage_expected": True},
            {"left_out_by": "project_config"},
            {"stage": "plan"},
            {"stage": "post_deploy"},
            {"extra": 1},
            {"expected_stages": ["plan", "pre_deploy", "post_deploy"]},
            {"expected_stages": ["plan", "post_deploy", "plan"]},
            {"expected_stages": ["post_deploy", "plan"]},
            {"expected_stages": ["plan"]},
            {"run_id": RUN_ID.upper()},
        ],
        ids=[
            "another kind",
            "stage expected",
            "left out by the project",
            "the plan stage",
            "the post-deploy stage",
            "an extra field",
            "the stage among the expected",
            "a stage twice",
            "another order",
            "a stage the policy cannot leave out",
            "an upper-case run id",
        ],
    )
    def test_an_answer_that_breaks_a_rule_is_malformed(self, changes: dict[str, Any]) -> None:
        with pytest.raises(ValidationError):
            self._parse(**changes)

    def test_an_answer_with_no_kind_is_malformed(self) -> None:
        answer = not_expected_answer()
        del answer["kind"]
        with pytest.raises(ValidationError):
            RunTokenAnswer.model_validate(answer)

    def test_an_answer_with_a_malformed_body_is_a_server_defect(self, identity_token: IdentityToken) -> None:
        recorder = Recorder(json_response(200, not_expected_answer(stage_expected=True)))
        with pytest.raises(ServerDefectError):
            ask_for_run_token(
                recorder.transport(),
                identity_token,
                token_request(stack_id=STACK_ID, environment="production", unit="root", stage="pre_deploy"),
            )

    def test_asking_returns_the_answer_and_registers_no_token(self, identity_token: IdentityToken) -> None:
        recorder = Recorder(json_response(200, not_expected_answer()))
        before = get_sensitive_filter().redact(RUN_TOKEN_VALUE)
        answer = ask_for_run_token(
            recorder.transport(),
            identity_token,
            token_request(stack_id=STACK_ID, environment="production", unit="root", stage="pre_deploy"),
        )
        assert isinstance(answer, StageNotExpectedResponse)
        assert get_sensitive_filter().redact(RUN_TOKEN_VALUE) == before

    def test_asking_still_holds_a_token_answer_to_the_request(self, identity_token: IdentityToken) -> None:
        """The token checks are the same whether the caller can take a not-expected answer or not."""
        recorder = Recorder(json_response(200, run_answer(stage="pre_deploy")))
        with pytest.raises(IntegrityError, match="a different run or stage from the one the CLI asked for"):
            ask_for_run_token(
                recorder.transport(),
                identity_token,
                token_request(stack_id=STACK_ID, environment="staging", unit="root", stage="pre_deploy"),
            )

    def test_a_stage_that_needs_a_token_refuses_the_answer(self, identity_token: IdentityToken) -> None:
        recorder = Recorder(json_response(200, not_expected_answer()))
        with pytest.raises(IntegrityError, match="does not expect the pre-deploy stage and issued no run token"):
            run_token(
                recorder.transport(),
                identity_token,
                token_request(stack_id=STACK_ID, environment="production", unit="root", stage="pre_deploy"),
            )


@pytest.mark.parametrize(
    ("stack_id", "environment_key", "application_key", "activity"),
    [
        (STACK_ID, "production", None, IAC_CHANGE),
        (None, None, "api", IMAGE_BUILD),
        (None, "production", "api", IMAGE_DEPLOY),
    ],
    ids=["run of a stack", "build run", "image deploy run"],
)
def test_a_run_s_activity_follows_what_it_names(
    stack_id: str | None, environment_key: str | None, application_key: str | None, activity: Activity
) -> None:
    assert activity_of_a_run(stack_id, environment_key, application_key) is activity


@pytest.mark.parametrize(
    ("stack_id", "environment_key", "application_key"),
    [(None, None, None), (STACK_ID, None, None), (STACK_ID, "production", "api"), (None, "production", None)],
    ids=["nothing", "a stack alone", "a stack and an application", "an environment alone"],
)
def test_a_run_that_names_no_known_shape_has_no_activity(
    stack_id: str | None, environment_key: str | None, application_key: str | None
) -> None:
    with pytest.raises(ValueError, match="a run names its stack and environment"):
        activity_of_a_run(stack_id, environment_key, application_key)


class TestAnswersAboutARuntimeCheckRun:
    """A change run's answer that names what only a runtime check run names is refused."""

    _SETTINGS_FIELDS = (
        "expected_cloud_accounts",
        "applied_identities",
        "current_units_record_digest",
        "units_no_longer_current",
    )
    _ANSWER_FIELDS = ("units_without_applied_identities", "current_units_known_from")

    def test_an_answer_with_all_six_fields_empty_is_accepted(self) -> None:
        answer = RunTokenResponse.model_validate(run_answer())
        assert answer.run_settings.expected_cloud_accounts == []
        assert answer.run_settings.applied_identities == []
        assert answer.run_settings.current_units_record_digest is None
        assert answer.run_settings.units_no_longer_current == []
        assert answer.units_without_applied_identities == []
        assert answer.current_units_known_from is None

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("expected_cloud_accounts", [{"provider": "aws", "accounts": ["0" * 11 + "1"]}]),
            (
                "applied_identities",
                [
                    {
                        "unit": "root",
                        "digest": "sha256:" + "6" * 64,
                        "bound_by_run": RUN_ID,
                        "bound_at": "2026-09-16T18:00:00Z",
                        "withheld_addresses": [],
                        "later_apply_without_a_document": None,
                    }
                ],
            ),
            ("current_units_record_digest", "sha256:" + "7" * 64),
            ("units_no_longer_current", ["old-unit"]),
        ],
    )
    def test_a_change_run_that_names_what_only_a_runtime_check_run_names_in_its_settings_is_refused(
        self, field: str, value: Any
    ) -> None:
        answer = run_answer()
        answer["run_settings"][field] = value
        with pytest.raises(ValidationError, match="only a runtime check run names"):
            RunTokenResponse.model_validate(answer)

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("units_without_applied_identities", ["root"]),
            ("current_units_known_from", "applied_documents_only"),
            ("current_units_known_from", "units_file"),
        ],
    )
    def test_a_change_run_that_names_what_only_a_runtime_check_run_names_in_its_answer_is_refused(
        self, field: str, value: Any
    ) -> None:
        with pytest.raises(ValidationError, match="only a runtime check run names"):
            RunTokenResponse.model_validate(run_answer(**{field: value}))

    @pytest.mark.parametrize("field", _SETTINGS_FIELDS)
    def test_settings_missing_a_runtime_check_field_are_refused(self, field: str) -> None:
        answer = run_answer()
        del answer["run_settings"][field]
        with pytest.raises(ValidationError, match=field):
            RunTokenResponse.model_validate(answer)

    @pytest.mark.parametrize("field", _ANSWER_FIELDS)
    def test_an_answer_missing_a_runtime_check_field_is_refused(self, field: str) -> None:
        answer = run_answer()
        del answer[field]
        with pytest.raises(ValidationError, match=field):
            RunTokenResponse.model_validate(answer)
