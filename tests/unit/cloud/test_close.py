"""Closing a run: sent with the job's identity token, naming the stack and the environment."""

from __future__ import annotations

import json
from typing import Any, get_args

import pytest
from iltero_schemas.models.common.fields import RUN_STAGES
from iltero_schemas.models.common.run_statement_gaps import MAX_UPLOADS_REFUSED_OR_NOT_CHECKED
from pydantic import ValidationError

from iltero.cloud.credentials import IdentityToken
from iltero.cloud.models.run_close import (
    MAX_DOCUMENTS_PER_UNIT,
    MAX_LISTED_NOT_EVALUATED,
    MAX_UNITS_IN_A_RUN,
    NotEvaluatedAssertion,
    RunCloseResponse,
)
from iltero.cloud.models.runs import DeployRunCloseRequest, RunCloseRequest
from iltero.cloud.runs.close import CLOSE_RUN, close_request, close_run
from iltero.cloud.transport_errors import RefusedError, RetryLaterError
from iltero.commands.platform.close import REASONS
from iltero.core.exceptions import IntegrityError, UsageError
from tests.unit.cloud.conftest import IDENTITY_TOKEN_VALUE, RUN_ID, STACK_ID, Recorder, json_response

_CHECK = {"id": "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED", "version": "1.0.0", "digest": "sha256:" + "1" * 64}


def _owed(
    unit: str | None, assertion_id: str = _CHECK["id"], record: str = "9", stage: str = "pre_deploy"
) -> dict[str, Any]:
    """An assertion ``unit`` owed with no accepted result, kept by the server under its own record."""
    check = {**_CHECK, "id": assertion_id}
    return {
        "unit": unit,
        "assertion": check,
        "stage": stage,
        "reason": "stage_not_run",
        "event_id": RUN_ID[:-1] + record,
    }


def close_answer(run_id: str = RUN_ID, **changes: Any) -> dict[str, Any]:
    """A close answer. Unless ``changes`` give ``units``, each unit's counts are those of the lists."""
    answer = {
        "apiVersion": "iltero.com/v1",
        "kind": "RunClosure",
        "run_id": run_id,
        "stack_id": STACK_ID,
        "environment_key": "production",
        "application_key": None,
        "status": "closed",
        "closed_at": "2026-09-16T20:00:00Z",
        "not_evaluated_count": 1,
        "not_evaluated": [_owed("root")],
        "missing_documents_count": 1,
        "missing_documents": [
            {"unit": "root", "stage": "pre_deploy", "document": "resource_identities", "reason": "not_received"}
        ],
        "stage_gaps_count": 0,
        "stage_gaps": [],
        "upload_budget_exceeded": None,
    } | changes
    if "units" not in changes:
        answer["units"] = units_of(answer["not_evaluated"], answer["missing_documents"], answer["stage_gaps"])
    return answer


def units_of(
    checks: list[dict[str, Any]], documents: list[dict[str, Any]], gaps: list[dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    """Each unit the lists name, with how many items of each list it owes; one entry for no unit when they name none."""
    owing: dict[str | None, list[int]] = {}
    for index, items in enumerate((checks, documents, gaps or [])):
        for item in items:
            owing.setdefault(item["unit"], [0, 0, 0])[index] += 1
    owing = owing or {"root": [0, 0, 0]}
    return [
        {
            "unit": unit,
            "not_evaluated_count": counts[0],
            "missing_documents_count": counts[1],
            "stage_gaps_count": counts[2],
        }
        for unit, counts in sorted(owing.items(), key=lambda pair: pair[0] or "")
    ]


def test_the_close_names_the_stack_and_the_environment_and_sends_the_identity_token(
    identity_token: IdentityToken,
) -> None:
    recorder = Recorder(json_response(200, close_answer()))
    answer = close_run(
        recorder.transport(),
        identity_token,
        close_request(stack_id=STACK_ID, environment="production", application=None, runtime_check=False),
    )
    request = recorder.requests[0]
    assert (request.method, request.url.path) == ("POST", "/v1/runs/close")
    assert json.loads(request.content) == {"stack_id": STACK_ID, "environment_key": "production"}
    assert request.headers["Authorization"] == f"Bearer {IDENTITY_TOKEN_VALUE}"
    assert answer.not_evaluated[0].reason == "stage_not_run"


def test_a_refused_close_says_which_job_may_close_the_run(identity_token: IdentityToken) -> None:
    recorder = Recorder(json_response(401, {}))
    request = close_request(stack_id=STACK_ID, environment="production", application=None, runtime_check=False)
    with pytest.raises(RefusedError, match="close the run from a job of its own, which runs after them"):
        close_run(recorder.transport(), identity_token, request)


@pytest.mark.parametrize(
    "changes",
    [{"stack_id": "8c2a5e91-3f4b-4d6c-9a1e-7b0d2c4f6e85"}, {"environment_key": "staging"}],
    ids=["another stack", "another environment"],
)
def test_a_close_of_another_stack_s_or_environment_s_run_is_refused(
    identity_token: IdentityToken, changes: dict[str, str]
) -> None:
    recorder = Recorder(json_response(200, close_answer(**changes)))
    with pytest.raises(IntegrityError, match="closed a different run from the one the CLI asked for"):
        close_run(
            recorder.transport(),
            identity_token,
            close_request(stack_id=STACK_ID, environment="production", application=None, runtime_check=False),
        )


def test_an_environment_the_server_cannot_accept_is_refused_before_any_request(identity_token: IdentityToken) -> None:
    recorder = Recorder()
    with pytest.raises(UsageError, match="cannot close the run"):
        close_run(
            recorder.transport(),
            identity_token,
            close_request(stack_id=STACK_ID, environment="Prod Env", application=None, runtime_check=False),
        )
    assert recorder.requests == []


def test_the_close_of_a_build_run_names_its_application(identity_token: IdentityToken) -> None:
    built = close_answer(stack_id=None, environment_key=None, application_key="api")
    recorder = Recorder(json_response(200, built))
    request = close_request(stack_id=STACK_ID, environment=None, application="api", runtime_check=False)
    answer = close_run(recorder.transport(), identity_token, request)
    assert json.loads(recorder.requests[0].content) == {"application_key": "api"}
    assert answer.application_key == "api"


def test_a_close_of_another_application_s_build_run_is_refused(identity_token: IdentityToken) -> None:
    other = close_answer(stack_id=None, environment_key=None, application_key="worker")
    recorder = Recorder(json_response(200, other))
    request = close_request(stack_id=STACK_ID, environment=None, application="api", runtime_check=False)
    with pytest.raises(IntegrityError, match="closed a different run from the one the CLI asked for"):
        close_run(recorder.transport(), identity_token, request)


def test_a_close_names_an_environment_an_application_or_both() -> None:
    with pytest.raises(UsageError, match="--application to close a build run, or both to close an image deploy run"):
        close_request(stack_id=STACK_ID, environment=None, application=None, runtime_check=False)


def test_a_close_naming_the_application_and_the_environment_closes_the_image_deploy_run() -> None:
    request = close_request(stack_id=STACK_ID, environment="production", application="api", runtime_check=False)
    assert isinstance(request.root, DeployRunCloseRequest)
    assert request.names() == (None, "production", "api")


@pytest.mark.parametrize("reason", ["results_not_evaluated", "scanner_not_run"])
def test_a_check_whose_results_were_all_not_evaluated_or_missing_is_named_so(reason: str) -> None:
    answer = close_answer()
    answer["not_evaluated"][0]["reason"] = reason
    assert RunCloseResponse.model_validate(answer).not_evaluated[0].reason == reason


def test_every_reason_the_server_gives_has_words() -> None:
    reasons = get_args(NotEvaluatedAssertion.model_fields["reason"].annotation)
    assert set(REASONS) == set(reasons)


def test_a_close_is_never_sent_twice(identity_token: IdentityToken) -> None:
    recorder = Recorder(json_response(503, {}, {"Retry-After": "1"}), json_response(200, close_answer()))
    with pytest.raises(RetryLaterError):
        close_run(
            recorder.transport(),
            identity_token,
            close_request(stack_id=STACK_ID, environment="production", application=None, runtime_check=False),
        )
    assert len(recorder.requests) == 1


def test_each_unit_owes_its_own_assertions_sorted_by_unit_then_assertion() -> None:
    owed = [
        _owed("network", record="1"),
        _owed("root", record="2"),
        _owed("root", "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC", "3"),
    ]
    answer = RunCloseResponse.model_validate(close_answer(not_evaluated=owed, not_evaluated_count=3))
    assert [(check.unit, check.assertion.id) for check in answer.not_evaluated] == [
        ("network", "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED"),
        ("root", "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED"),
        ("root", "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"),
    ]


def test_a_run_that_named_no_unit_names_no_unit_on_what_it_owed() -> None:
    answer = RunCloseResponse.model_validate(
        close_answer(
            not_evaluated=[_owed(None)],
            missing_documents=[{"unit": None, "stage": "plan", "document": "resource_identities", "reason": "refused"}],
        )
    )
    assert answer.not_evaluated[0].unit is None and answer.missing_documents[0].unit is None


@pytest.mark.parametrize(
    "owed",
    [
        [_owed("root", record="1"), _owed("root", record="2")],
        [_owed("root", record="1"), _owed("network", record="2")],
        [_owed("root", record="1", stage="pre_deploy"), _owed("root", record="2", stage="plan")],
    ],
    ids=["one assertion twice for a unit and stage", "units out of order", "stages out of order"],
)
def test_assertions_out_of_order_or_twice_for_a_unit_and_stage_are_refused(owed: list[dict[str, Any]]) -> None:
    with pytest.raises(ValueError, match="sorted by unit, assertion id and stage"):
        RunCloseResponse.model_validate(close_answer(not_evaluated=owed, not_evaluated_count=2))


def test_an_assertion_missing_at_two_stages_of_a_unit_is_listed_once_for_each() -> None:
    owed = [_owed("root", record="1", stage="plan"), _owed("root", record="2", stage="pre_deploy")]
    answer = RunCloseResponse.model_validate(close_answer(not_evaluated=owed, not_evaluated_count=2))
    assert [check.stage for check in answer.not_evaluated] == ["plan", "pre_deploy"]


def test_two_assertions_naming_one_stored_record_are_refused() -> None:
    owed = [_owed("network"), _owed("root")]
    with pytest.raises(ValueError, match="its own stored record"):
        RunCloseResponse.model_validate(close_answer(not_evaluated=owed, not_evaluated_count=2))


@pytest.mark.parametrize(
    "documents",
    [
        [{"unit": "root", "stage": "pre_deploy", "document": "resource_identities", "reason": "not_received"}] * 2,
        [
            {"unit": "root", "stage": "pre_deploy", "document": "resource_identities", "reason": "not_received"},
            {"unit": "root", "stage": "post_deploy", "document": "resource_identities", "reason": "not_received"},
        ],
    ],
    ids=["a document twice", "stages out of code-point order"],
)
def test_missing_documents_out_of_order_or_twice_are_refused(documents: list[dict[str, Any]]) -> None:
    with pytest.raises(ValueError, match="sorted by unit, stage and document"):
        RunCloseResponse.model_validate(close_answer(missing_documents=documents, missing_documents_count=2))


def test_a_missing_documents_count_that_is_not_its_list_is_refused() -> None:
    with pytest.raises(ValueError, match="missing_documents_count counts"):
        RunCloseResponse.model_validate(close_answer(missing_documents_count=2))


def test_the_answer_lists_at_most_its_limit_of_assertions_and_counts_them_all() -> None:
    listed = [_owed("root", f"ILT.A.N{index:04}", f"{index:04}"[-1]) for index in range(3)]
    unit = {"unit": "root", "not_evaluated_count": 5000, "missing_documents_count": 1, "stage_gaps_count": 0}
    answer = close_answer(not_evaluated=listed, not_evaluated_count=5000, units=[unit])
    with pytest.raises(ValueError, match="up to its limit"):
        RunCloseResponse.model_validate(answer)
    assert RunCloseResponse.model_fields["not_evaluated"].metadata[0].max_length == MAX_LISTED_NOT_EVALUATED


def test_a_count_below_the_limit_must_be_the_list() -> None:
    with pytest.raises(ValueError, match="up to its limit"):
        RunCloseResponse.model_validate(close_answer(not_evaluated_count=2))


@pytest.mark.parametrize(
    ("units", "says"),
    [
        (
            [
                {"unit": "root", "not_evaluated_count": 1, "missing_documents_count": 1, "stage_gaps_count": 0},
                {"unit": "network", "not_evaluated_count": 0, "missing_documents_count": 0, "stage_gaps_count": 0},
            ],
            "units is sorted by unit",
        ),
        (
            [{"unit": "root", "not_evaluated_count": 2, "missing_documents_count": 1, "stage_gaps_count": 0}],
            "not_evaluated_count add up",
        ),
        (
            [{"unit": "root", "not_evaluated_count": 1, "missing_documents_count": 0, "stage_gaps_count": 0}],
            "missing_documents_count add up",
        ),
        ([], "at least 1"),
    ],
    ids=["out of order", "assertions do not add up", "documents do not add up", "no unit"],
)
def test_the_units_are_in_order_once_each_and_add_up_to_the_run(units: list[dict[str, Any]], says: str) -> None:
    with pytest.raises(ValueError, match=says):
        RunCloseResponse.model_validate(close_answer(units=units))


def test_a_run_that_named_no_unit_has_one_entry_for_no_unit() -> None:
    answer = RunCloseResponse.model_validate(
        close_answer(not_evaluated=[_owed(None)], missing_documents=[], missing_documents_count=0)
    )
    assert [unit.unit for unit in answer.units] == [None]


def test_units_sort_in_code_point_order() -> None:
    """An upper-case name sorts before a lower-case one in code-point order."""
    owed = [_owed("Zeta", record="1"), _owed("alpha", record="2")]
    answer = close_answer(not_evaluated=owed, not_evaluated_count=2, missing_documents=[], missing_documents_count=0)
    assert [unit.unit for unit in RunCloseResponse.model_validate(answer).units] == ["Zeta", "alpha"]


def test_the_largest_close_answer_fits_its_cap() -> None:
    """Every list at its longest, every field at its longest, and a unit name of four-byte characters."""
    unit = "\U0001f600" * 256
    check = {"id": "A" * 128, "version": "9" * 32, "digest": "sha256:" + "1" * 64}
    owed = {
        "unit": unit,
        "assertion": check,
        "stage": "post_deploy",
        "reason": "results_not_evaluated",
        "event_id": RUN_ID,
    }
    document = {"unit": unit, "stage": "post_deploy", "document": "resource_identities", "reason": "not_received"}
    totals = {"unit": unit, "not_evaluated_count": 10**9, "missing_documents_count": 10**9, "stage_gaps_count": 0}
    refused = {"digest": "sha256:" + "1" * 64, "reason": "a" * 64}
    # Every stage of every unit is a gap, and the answer lists no more refusals than its limit, all in one of them.
    empty = {"unit": unit, "refused_records": [], "refused_uploads": [], "records_not_checked": []}
    gaps = [{**empty, "stage": stage} for stage in RUN_STAGES] * MAX_UNITS_IN_A_RUN
    gaps[0] = {**gaps[0], "refused_records": [refused] * MAX_UPLOADS_REFUSED_OR_NOT_CHECKED}
    longest = {
        **close_answer(),
        "stage_gaps": gaps,
        "upload_budget_exceeded": {"stage": "post_verify", "unit": unit, "received_at": "2026-09-16T20:00:00Z"},
        "not_evaluated": [owed] * MAX_LISTED_NOT_EVALUATED,
        "missing_documents": [document] * (MAX_DOCUMENTS_PER_UNIT * MAX_UNITS_IN_A_RUN),
        "units": [totals] * MAX_UNITS_IN_A_RUN,
    }
    # The server's encoder may escape each character and space out the keys, so the longest form counts.
    assert len(json.dumps(longest, indent=1).encode()) < CLOSE_RUN.answer_cap


def _answer_with_units(count: int) -> dict[str, Any]:
    """A close answer that owes nothing and lists ``count`` distinct units in order, so only their number can fail."""
    units = [
        {"unit": f"unit-{index:04d}", "not_evaluated_count": 0, "missing_documents_count": 0, "stage_gaps_count": 0}
        for index in range(count)
    ]
    return close_answer(
        not_evaluated=[], not_evaluated_count=0, missing_documents=[], missing_documents_count=0, units=units
    )


def test_a_close_answer_lists_at_most_the_units_a_units_file_can_declare() -> None:
    assert len(RunCloseResponse.model_validate(_answer_with_units(MAX_UNITS_IN_A_RUN)).units) == MAX_UNITS_IN_A_RUN
    with pytest.raises(ValidationError, match="at most"):
        RunCloseResponse.model_validate(_answer_with_units(MAX_UNITS_IN_A_RUN + 1))


def test_a_close_answer_for_a_build_run_names_its_application_and_no_stack() -> None:
    answer = RunCloseResponse.model_validate(close_answer(stack_id=None, environment_key=None, application_key="api"))
    assert (answer.application_key, answer.stack_id, answer.environment_key) == ("api", None, None)


def test_a_close_answer_that_names_a_stack_and_an_application_is_refused() -> None:
    with pytest.raises(ValidationError, match="its application and environment"):
        RunCloseResponse.model_validate(close_answer(application_key="api"))


def test_a_close_answer_for_an_image_deploy_run_names_its_application_and_environment() -> None:
    answer = RunCloseResponse.model_validate(close_answer(stack_id=None, application_key="api"))
    assert (answer.application_key, answer.environment_key, answer.stack_id) == ("api", "production", None)


def test_a_close_answer_that_names_only_an_environment_is_refused() -> None:
    with pytest.raises(ValidationError, match="its application and environment"):
        RunCloseResponse.model_validate(close_answer(stack_id=None))


def test_an_image_deploy_run_close_request_names_the_application_and_the_environment_only() -> None:
    body = {"application_key": "api", "environment_key": "production"}
    request = RunCloseRequest.model_validate(body)
    assert isinstance(request.root, DeployRunCloseRequest)
    assert request.model_dump(mode="json") == body
    assert request.names() == (None, "production", "api")
    with pytest.raises(ValidationError):
        RunCloseRequest.model_validate({**body, "stack_id": STACK_ID})


def test_a_close_answer_for_a_build_run_to_a_change_run_s_request_is_refused(identity_token: IdentityToken) -> None:
    recorder = Recorder(json_response(200, close_answer(stack_id=None, environment_key=None, application_key="api")))
    with pytest.raises(IntegrityError, match="closed a different run from the one the CLI asked for"):
        close_run(
            recorder.transport(),
            identity_token,
            close_request(stack_id=STACK_ID, environment="production", application=None, runtime_check=False),
        )


def test_a_build_run_close_request_names_the_application_only() -> None:
    request = RunCloseRequest.model_validate({"application_key": "api"})
    assert request.model_dump(mode="json") == {"application_key": "api"}
    with pytest.raises(ValidationError):
        RunCloseRequest.model_validate({"application_key": "api", "stack_id": STACK_ID, "environment_key": "staging"})


def test_a_missing_document_without_a_reason_or_with_another_is_refused() -> None:
    entry = {"unit": "root", "stage": "pre_deploy", "document": "resource_identities"}
    for document in (entry, {**entry, "reason": "lost"}):
        with pytest.raises(ValueError, match="reason"):
            RunCloseResponse.model_validate(close_answer(missing_documents=[document]))


def test_an_image_deploy_run_s_close_answer_to_a_build_run_s_request_is_refused(identity_token: IdentityToken) -> None:
    recorder = Recorder(json_response(200, close_answer(stack_id=None, application_key="api")))
    with pytest.raises(IntegrityError, match="closed a different run from the one the CLI asked for"):
        close_run(recorder.transport(), identity_token, RunCloseRequest.model_validate({"application_key": "api"}))


def test_a_build_run_s_close_answer_to_an_image_deploy_run_s_request_is_refused(identity_token: IdentityToken) -> None:
    recorder = Recorder(json_response(200, close_answer(stack_id=None, environment_key=None, application_key="api")))
    request = RunCloseRequest.model_validate({"application_key": "api", "environment_key": "production"})
    with pytest.raises(IntegrityError, match="closed a different run from the one the CLI asked for"):
        close_run(recorder.transport(), identity_token, request)


@pytest.mark.parametrize(
    "answered",
    [
        {"stack_id": None, "environment_key": "staging", "application_key": "api"},
        {"stack_id": None, "application_key": "worker"},
        {},
    ],
    ids=["another environment", "another application", "a run of a stack"],
)
def test_a_close_answer_for_another_run_to_an_image_deploy_run_s_request_is_refused(
    identity_token: IdentityToken, answered: dict[str, Any]
) -> None:
    recorder = Recorder(json_response(200, close_answer(**answered)))
    request = RunCloseRequest.model_validate({"application_key": "api", "environment_key": "production"})
    with pytest.raises(IntegrityError, match="closed a different run from the one the CLI asked for"):
        close_run(recorder.transport(), identity_token, request)
