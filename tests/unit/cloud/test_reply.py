"""The reply: a change run's parts or a build run's verified source, accepted only for the run that asked."""

from __future__ import annotations

from typing import Any

import pytest
from iltero_schemas.models.common.server_held_parts import AttestationNotSent, VerifiedSource
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer
from pydantic import ValidationError

from iltero.cloud.models.reply import AssuranceReply, ReplyRequest
from iltero.cloud.models.runs import RunTermsResponse
from iltero.cloud.reply import run_reply
from iltero.cloud.transport_errors import ServerDefectError
from iltero.core.exceptions import IntegrityError
from tests.unit.cloud.conftest import COMMIT, DEPLOY_AGE_LIMIT, RUN_ID, STACK_ID, run_terms
from tests.written_vectors import sample_record

_UNKNOWN = {"__unknown": True, "reason": "not_supplied_by_the_server"}
_NOT_SENT = {"outcome": "not_sent"}
_DEFINITION = {
    "repository": "acme/app",
    "path": ".github/workflows/deploy.yml",
    "ref": "refs/heads/main",
    "commit": COMMIT,
}
_VERIFIED_SOURCE = {
    "commit": COMMIT,
    "ci_provider": "github_actions",
    "ci_instance": "github.com",
    "repository_id": "7001",
    "repository": "acme/app",
    "ci_run_id": "9876543",
    "ci_run_attempt": 1,
    "pipeline_definition": _DEFINITION,
    "job_definition": _DEFINITION,
    "job_definition_admitted_by_protected_tag": None,
}

_REPOSITORY = {"host": "github", "instance": "github.com", "repository_id": "7001"}
_ACCEPTED_BUILD = {
    "run_id": RUN_ID,
    "record_digest": "sha256:" + "7" * 64,
    "platform_digests": ["sha256:" + "8" * 64],
    "platforms": [{"digest": "sha256:" + "8" * 64, "platform": "linux/amd64"}],
    "verified_commit": COMMIT,
    "build_commit": COMMIT,
    "repository": _REPOSITORY,
    "scanner_pin_digest": None,
    "vulnerability_scans": None,
}
# A commit review the server could serve: no administrator recorded where the review starts.
_NO_STARTING_POINT = {
    "outcome": "no_review_starting_point",
    "host_reading_id": RUN_ID,
    "host_reading_digest": "sha256:" + "9" * 64,
    "decided_at": "2026-09-16T18:29:00Z",
    "repository": _REPOSITORY,
    "head_commit": COMMIT,
    "written_by": {"__unknown": True, "reason": "not_supplied_by_the_server"},
}
_DEPLOY_SCOPE = {"stack_id": None, "environment_key": "production", "application_key": "api"}


def _change_reply(**changes: Any) -> dict[str, Any]:
    """The reply a change run's stage gets, with ``changes`` applied at the top level.

    At the pre-deploy stage the commit review is the unknown marker, unless ``changes`` names one.
    """
    stage = changes.get("stage", "plan")
    reply: dict[str, Any] = {
        "apiVersion": "iltero.com/v1",
        "kind": "AssuranceReply",
        "run_id": RUN_ID,
        "stage": "plan",
        "scope": {
            "stack_id": STACK_ID,
            "environment_key": "production",
            "application_key": None,
            "change_digest": "sha256:" + "6" * 64,
        },
        "issued_at": "2026-09-16T18:30:00Z",
        "approvals": [],
        "evaluations": [],
        "verified_source": _VERIFIED_SOURCE if stage == "pre_deploy" else None,
        "attestation_outcome": None,
        "accepted_build": None,
        "commit_review": _UNKNOWN if stage == "pre_deploy" else None,
    }
    reply.update(changes)
    if "apply_job_details" not in changes:
        # A run of a stack's reply holds the apply job's details at its pre-deploy stage, and only there.
        at_pre_deploy = reply["stage"] == "pre_deploy" and reply["scope"]["stack_id"] is not None
        reply["apply_job_details"] = _UNKNOWN if at_pre_deploy else None
    return reply


def _build_reply(**changes: Any) -> dict[str, Any]:
    """The reply a build run's plan stage gets, with ``changes`` applied at the top level."""
    scope = {"stack_id": None, "environment_key": None, "application_key": "api", "change_digest": "sha256:" + "6" * 64}
    nothing = {"approvals": None, "evaluations": None, "commit_review": None}
    built = {"verified_source": _VERIFIED_SOURCE, "attestation_outcome": _NOT_SENT}
    return _change_reply(scope=scope, **nothing, **built) | changes


def test_the_reply_of_a_change_run_holds_its_three_parts_and_nothing_about_a_build() -> None:
    assert AssuranceReply.model_validate(_change_reply()).verified_source is None
    with pytest.raises(ValidationError, match="the reply of a change run"):
        AssuranceReply.model_validate(_change_reply(attestation_outcome=_NOT_SENT))
    with pytest.raises(ValidationError, match="the reply of a change run"):
        AssuranceReply.model_validate(_change_reply(approvals=None))


def test_a_change_run_s_reply_holds_the_verified_source_at_the_pre_deploy_stage_and_only_there() -> None:
    at_pre_deploy = AssuranceReply.model_validate(_change_reply(stage="pre_deploy"))
    assert isinstance(at_pre_deploy.verified_source, VerifiedSource)
    assert at_pre_deploy.verified_source.pipeline_definition.path == ".github/workflows/deploy.yml"
    assert at_pre_deploy.verified_source.job_definition.commit == COMMIT
    with pytest.raises(ValidationError, match="verified source at the pre-deploy stage, and only there"):
        AssuranceReply.model_validate(_change_reply(stage="pre_deploy", verified_source=None))
    with pytest.raises(ValidationError, match="verified source at the pre-deploy stage, and only there"):
        AssuranceReply.model_validate(_change_reply(verified_source=_VERIFIED_SOURCE))


def test_a_change_run_s_pre_deploy_reply_may_hold_the_unknown_marker_for_the_verified_source() -> None:
    reply = AssuranceReply.model_validate(_change_reply(stage="pre_deploy", verified_source=_UNKNOWN))
    assert isinstance(reply.verified_source, NotSuppliedByTheServer)
    with pytest.raises(ValidationError, match="verified source at the pre-deploy stage, and only there"):
        AssuranceReply.model_validate(_change_reply(verified_source=_UNKNOWN))


def test_a_verified_source_without_its_pipeline_definitions_is_refused() -> None:
    for name in ("pipeline_definition", "job_definition"):
        source = {key: value for key, value in _VERIFIED_SOURCE.items() if key != name}
        with pytest.raises(ValidationError, match=name):
            AssuranceReply.model_validate(_change_reply(stage="pre_deploy", verified_source=source))


def test_the_reply_of_a_build_run_holds_only_its_verified_source_and_attestation_outcome() -> None:
    reply = AssuranceReply.model_validate(_build_reply())
    assert isinstance(reply.verified_source, VerifiedSource) and reply.verified_source.commit == COMMIT
    with pytest.raises(ValidationError, match="the reply of a build run"):
        AssuranceReply.model_validate(_build_reply(verified_source=_UNKNOWN))
    with pytest.raises(ValidationError, match="the reply of a build run"):
        AssuranceReply.model_validate(_build_reply(verified_source=None))
    with pytest.raises(ValidationError, match="the reply of a build run"):
        AssuranceReply.model_validate(_build_reply(attestation_outcome=None))
    with pytest.raises(ValidationError, match="the reply of a build run"):
        AssuranceReply.model_validate(_build_reply(approvals=[]))
    with pytest.raises(ValidationError, match="the reply of a build run"):
        AssuranceReply.model_validate(_build_reply(accepted_build=_ACCEPTED_BUILD))


def _deploy_reply(**changes: Any) -> dict[str, Any]:
    """The reply an image deploy run's pre-deploy stage gets, with ``changes`` applied at the top level."""
    scope = {**_DEPLOY_SCOPE, "change_digest": "sha256:" + "6" * 64}
    return _change_reply(stage="pre_deploy", scope=scope, accepted_build=_ACCEPTED_BUILD) | changes


@pytest.mark.parametrize("accepted", [_ACCEPTED_BUILD, None], ids=["a build", "no build"])
def test_the_reply_of_an_image_deploy_run_holds_the_parts_of_a_change_run_and_the_build_the_server_accepted(
    accepted: dict[str, Any] | None,
) -> None:
    reply = AssuranceReply.model_validate(_deploy_reply(accepted_build=accepted))
    assert reply.approvals == [] and reply.verified_source is not None
    assert (reply.accepted_build is None) == (accepted is None)


def test_the_reply_of_an_image_deploy_run_holds_nothing_about_the_build_run() -> None:
    with pytest.raises(ValidationError, match="verified source at the pre-deploy stage, and only there"):
        AssuranceReply.model_validate(_deploy_reply(verified_source=None))
    with pytest.raises(ValidationError, match="the reply of a change run"):
        AssuranceReply.model_validate(_deploy_reply(attestation_outcome=_NOT_SENT))
    with pytest.raises(ValidationError, match="the reply of a change run"):
        AssuranceReply.model_validate(_deploy_reply(approvals=None))


def test_a_deploy_reply_that_names_an_accepted_external_image_is_refused() -> None:
    """The CLI does not read an accepted external image yet. Its records say the server accepted none, which holds only
    because a reply that names one is refused."""
    with pytest.raises(ValidationError, match="accepted_external_image"):
        AssuranceReply.model_validate(_deploy_reply(accepted_build=None, accepted_external_image={"digest": "x"}))


def test_the_reply_of_a_run_of_a_stack_name_no_accepted_build() -> None:
    with pytest.raises(ValidationError, match="only an image deploy run's reply names an accepted build"):
        AssuranceReply.model_validate(_change_reply(accepted_build=_ACCEPTED_BUILD))


def test_every_reply_names_its_accepted_build_even_when_there_is_none() -> None:
    reply = _change_reply()
    del reply["accepted_build"]
    with pytest.raises(ValidationError, match="accepted_build"):
        AssuranceReply.model_validate(reply)


@pytest.mark.parametrize(
    "scope",
    [
        {"stack_id": STACK_ID, "environment_key": "production", "application_key": "api"},
        {"stack_id": None, "environment_key": "production", "application_key": None},
        {"stack_id": STACK_ID, "environment_key": None, "application_key": "api"},
        {"stack_id": STACK_ID, "environment_key": None, "application_key": None},
        {"stack_id": None, "environment_key": None, "application_key": None},
    ],
    ids=["all three", "only an environment", "a stack and an application", "only a stack", "nothing"],
)
def test_a_reply_issued_for_no_kind_of_run_is_refused(scope: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match="its application and environment \\(an image deploy run\\)"):
        AssuranceReply.model_validate(_change_reply(scope={**scope, "change_digest": "sha256:" + "6" * 64}))


def test_a_reply_that_still_carries_exceptions_is_refused() -> None:
    """The server serves exceptions only with a run token, so a reply that carries them is a defect."""
    with pytest.raises(ValidationError, match="exceptions"):
        AssuranceReply.model_validate(_change_reply() | {"exceptions": []})


def test_every_field_of_the_reply_scope_is_required() -> None:
    reply = _change_reply()
    del reply["scope"]["application_key"]
    with pytest.raises(ValidationError):
        AssuranceReply.model_validate(reply)


def test_a_change_run_reads_its_parts_and_no_verified_source() -> None:
    received = _change_reply()
    stage = run_reply(AssuranceReply.model_validate(received), received, RunTermsResponse.model_validate(run_terms()))
    assert stage.approvals == []
    assert isinstance(stage.verified_source, NotSuppliedByTheServer) and stage.served_by == "server"
    assert isinstance(stage.attestation_outcome, NotSuppliedByTheServer)


def test_a_pre_deploy_stage_reads_the_verified_source_the_server_sent() -> None:
    received = _pre_deploy_reply()
    terms = RunTermsResponse.model_validate(run_terms(stage="pre_deploy"))
    stage = run_reply(AssuranceReply.model_validate(received), received, terms)
    assert not isinstance(stage.verified_source, NotSuppliedByTheServer)
    assert stage.verified_source.job_definition.path == ".github/workflows/deploy.yml"


def test_the_reply_of_a_build_run_is_refused_in_a_change_run() -> None:
    received = _build_reply()
    with pytest.raises(IntegrityError, match="another run, stage, stack, environment or application"):
        run_reply(AssuranceReply.model_validate(received), received, RunTermsResponse.model_validate(run_terms()))


def _build_terms(application_key: str = "api") -> RunTermsResponse:
    """The terms of a build run's plan stage, for ``application_key``."""
    terms = run_terms()
    settings = terms["run_settings"]
    settings.update(
        type="build",
        stack_id=None,
        scanner_pin_digest=None,
        environment_key=None,
        application_key=application_key,
        scanner_check_mapping=None,
    )
    settings["checks_enforced_in_advisory_mode"] = []
    settings["exceptions_approved_by_the_run_starter"] = None
    settings["change_author_approvals"] = None
    settings["policy"]["is_production"] = None
    settings["expected_stages"] = ["plan"]
    return RunTermsResponse.model_validate(terms)


def test_a_build_run_reads_its_verified_source_and_attestation_outcome_and_no_change_parts() -> None:
    received = _build_reply()
    stage = run_reply(AssuranceReply.model_validate(received), received, _build_terms())
    assert not isinstance(stage.verified_source, NotSuppliedByTheServer) and stage.verified_source.commit == COMMIT
    assert stage.attestation_outcome == AttestationNotSent(outcome="not_sent")
    parts = (stage.approvals, stage.evaluations)
    assert all(isinstance(part, NotSuppliedByTheServer) for part in parts)


def test_the_reply_of_a_change_run_is_refused_in_a_build_run() -> None:
    received = _change_reply()
    with pytest.raises(IntegrityError, match="another run, stage, stack, environment or application"):
        run_reply(AssuranceReply.model_validate(received), received, _build_terms())


def test_the_reply_of_another_application_is_refused() -> None:
    received = _build_reply()
    with pytest.raises(IntegrityError, match="another run, stage, stack, environment or application"):
        run_reply(AssuranceReply.model_validate(received), received, _build_terms("worker"))


# The application the image deploy run in these tests is for.
DEPLOYED_APPLICATION = "api"


def _deploy_terms(environment_key: str = "production") -> RunTermsResponse:
    """The terms of an image deploy run's pre-deploy stage, for ``DEPLOYED_APPLICATION`` in ``environment_key``."""
    terms = run_terms()
    terms["stage"] = "pre_deploy"
    settings = terms["run_settings"]
    settings.update(stack_id=None, scanner_pin_digest=None, environment_key=environment_key, scanner_check_mapping=None)
    settings["vulnerability_database_age_limit"] = dict(DEPLOY_AGE_LIMIT)
    settings["application_key"] = DEPLOYED_APPLICATION
    settings["expected_stages"] = ["pre_deploy", "post_deploy"]
    return RunTermsResponse.model_validate(terms)


def test_the_reply_of_the_image_deploy_run_that_asked_is_accepted() -> None:
    received = _deploy_reply()
    assert run_reply(AssuranceReply.model_validate(received), received, _deploy_terms()).served_by == "server"


@pytest.mark.parametrize(
    ("received", "terms"),
    [
        (_deploy_reply(), RunTermsResponse.model_validate(run_terms(stage="pre_deploy"))),
        (_deploy_reply(), _deploy_terms("staging")),
        (_change_reply(stage="pre_deploy"), _deploy_terms()),
        (_build_reply(stage="pre_deploy"), _deploy_terms()),
    ],
    ids=[
        "image deploy reply in a run of a stack",
        "another environment",
        "stack reply in an image deploy run",
        "build reply in an image deploy run",
    ],
)
def test_a_reply_of_another_kind_of_run_or_environment_is_refused_in_an_image_deploy_run(
    received: dict[str, Any], terms: RunTermsResponse
) -> None:
    with pytest.raises(IntegrityError, match="another run, stage, stack, environment or application"):
        run_reply(AssuranceReply.model_validate(received), received, terms)


def test_every_reply_names_its_commit_review_even_when_there_is_none() -> None:
    reply = _change_reply()
    del reply["commit_review"]
    with pytest.raises(ValidationError, match="commit_review"):
        AssuranceReply.model_validate(reply)


@pytest.mark.parametrize(
    "reply",
    [_change_reply(stage="pre_deploy", commit_review=None), _deploy_reply(commit_review=None)],
    ids=["a run of a stack", "an image deploy run"],
)
def test_a_change_run_s_reply_at_the_pre_deploy_stage_holds_the_commit_review(reply: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match="commit review at the pre-deploy stage, and only there"):
        AssuranceReply.model_validate(reply)


@pytest.mark.parametrize("stage", ["plan", "post_deploy", "post_verify"])
def test_a_change_run_s_reply_at_another_stage_holds_no_commit_review(stage: str) -> None:
    with pytest.raises(ValidationError, match="commit review at the pre-deploy stage, and only there"):
        AssuranceReply.model_validate(_change_reply(stage=stage, commit_review=_UNKNOWN))


def test_the_reply_of_a_build_run_holds_no_commit_review() -> None:
    with pytest.raises(ValidationError, match="the reply of a build run"):
        AssuranceReply.model_validate(_build_reply(commit_review=_UNKNOWN))


@pytest.mark.parametrize("review", [_UNKNOWN, _NO_STARTING_POINT], ids=["the marker", "a served review"])
def test_a_stage_reads_the_commit_review_the_server_sent(review: dict[str, Any]) -> None:
    received = _deploy_reply(commit_review=review)
    stage = run_reply(AssuranceReply.model_validate(received), received, _deploy_terms())
    assert stage.commit_review.model_dump(mode="json", by_alias=True) == review


def test_a_stage_with_no_commit_review_in_its_reply_reads_the_marker() -> None:
    received = _change_reply()
    stage = run_reply(AssuranceReply.model_validate(received), received, RunTermsResponse.model_validate(run_terms()))
    assert isinstance(stage.commit_review, NotSuppliedByTheServer)


# The server's details of the job that applies an infrastructure change, as the contract's later-job record keeps
# them, issued when the server's reply below says.
_APPLY_JOB: dict[str, Any] = sample_record("iac/tracked_run_deployed.json")["stages"]["pre_deploy"]["apply_job_details"]
_ISSUED_AT = "2026-09-16T18:30:00Z"


def _pre_deploy_reply(**changes: Any) -> dict[str, Any]:
    """The reply of a run of a stack's pre-deploy stage, with the apply job's details issued at the reply's own time."""
    apply_job = _APPLY_JOB | {"reply_issued_at": _ISSUED_AT, "plan_stage_record_accepted_at": "2026-09-16T18:00:00Z"}
    return _change_reply(stage="pre_deploy", apply_job_details=apply_job) | changes


def test_a_run_of_a_stack_s_reply_holds_the_apply_job_s_details_at_its_pre_deploy_stage() -> None:
    assert AssuranceReply.model_validate(_pre_deploy_reply()).apply_job_details is not None
    assert AssuranceReply.model_validate(_change_reply(stage="pre_deploy")).apply_job_details == NotSuppliedByTheServer(
        **_UNKNOWN
    )


def test_a_run_of_a_stack_s_pre_deploy_reply_without_the_apply_job_s_details_is_refused() -> None:
    with pytest.raises(ValidationError, match="holds the apply job's details at the pre-deploy stage"):
        AssuranceReply.model_validate(_change_reply(stage="pre_deploy", apply_job_details=None))


@pytest.mark.parametrize("stage", ["plan", "post_deploy", "post_verify"])
def test_the_apply_job_s_details_at_another_stage_are_refused(stage: str) -> None:
    with pytest.raises(ValidationError, match="holds the apply job's details at the pre-deploy stage"):
        AssuranceReply.model_validate(_change_reply(stage=stage, apply_job_details=_UNKNOWN))


def test_an_image_deploy_run_s_reply_holds_no_apply_job_s_details() -> None:
    with pytest.raises(ValidationError, match="holds the apply job's details at the pre-deploy stage"):
        AssuranceReply.model_validate(_deploy_reply(apply_job_details=_UNKNOWN))


def test_a_build_run_s_reply_holds_no_apply_job_s_details() -> None:
    with pytest.raises(ValidationError, match="the reply of a build run"):
        AssuranceReply.model_validate(_build_reply(apply_job_details=_UNKNOWN))


def test_a_stage_reads_the_apply_job_s_details_the_server_sent() -> None:
    received = _pre_deploy_reply()
    terms = RunTermsResponse.model_validate(run_terms(stage="pre_deploy"))
    stage = run_reply(AssuranceReply.model_validate(received), received, terms)
    assert stage.apply_job_details.model_dump(mode="json") == received["apply_job_details"]


def test_apply_job_details_issued_at_the_same_instant_written_with_another_precision_are_accepted() -> None:
    received = _pre_deploy_reply(issued_at="2026-09-16T18:30:00.000Z")
    terms = RunTermsResponse.model_validate(run_terms(stage="pre_deploy"))
    run_reply(AssuranceReply.model_validate(received), received, terms)


def test_apply_job_details_issued_at_another_time_than_the_reply_says_are_an_integrity_failure() -> None:
    received = _pre_deploy_reply(issued_at="2026-09-16T18:31:00Z")
    terms = RunTermsResponse.model_validate(run_terms(stage="pre_deploy"))
    with pytest.raises(IntegrityError, match="give different issue times"):
        run_reply(AssuranceReply.model_validate(received), received, terms)


def test_a_reply_request_names_its_unit_by_the_unit_rule() -> None:
    checked = {"kind": "container_image", "repository": "registry.example/app", "digest": "sha256:" + "6" * 64}
    request = {
        "checked_content": checked,
        "saved_plan_file_digest": None,
        "rendered_plan": None,
        "addresses_named_in_the_plan": None,
    }
    assert ReplyRequest.model_validate({**request, "unit": "network-1"}).unit == "network-1"
    for unit in ("Network", "con", "a" * 65):
        with pytest.raises(ValidationError):
            ReplyRequest.model_validate({**request, "unit": unit})


def _author_approval() -> dict[str, Any]:
    """An approval by an author of the change, which the policy permitted."""
    return {
        "id": "approval-1",
        "actor": {"provider": "github", "id": "4242", "account_kind": "user"},
        "roles": [],
        "status": "approved",
        "subject": {"kind": "run", "id": RUN_ID},
        "method": "ci_deployment_review",
        "bound_to": {"ci_run_id": "9001", "ci_run_attempt": 1, "ci_job_id": "deploy"},
        "independence": "independent",
        "authorship": "author_permitted_by_policy",
        "policy_version": "3",
        "timestamp": "2026-09-16T18:40:00Z",
        "reviewer_configuration": {"outcome": "no_reviewers_required", "read_at": "2026-09-16T18:40:00Z"},
    }


def test_an_approval_by_an_author_is_refused_when_the_run_s_settings_do_not_count_it() -> None:
    received = _change_reply(approvals=[_author_approval()])
    terms = run_terms()
    terms["run_settings"]["change_author_approvals"] = "not_counted"
    with pytest.raises(ServerDefectError, match="do not count an approval by an author of the change"):
        run_reply(AssuranceReply.model_validate(received), received, RunTermsResponse.model_validate(terms))


def test_an_approval_by_an_author_is_read_when_the_run_s_settings_count_it() -> None:
    received = _change_reply(approvals=[_author_approval()])
    terms = run_terms()
    terms["run_settings"]["change_author_approvals"] = "counted_by_policy"
    stage = run_reply(AssuranceReply.model_validate(received), received, RunTermsResponse.model_validate(terms))
    assert isinstance(stage.approvals, list) and len(stage.approvals) == 1


def test_an_approval_whose_authorship_could_not_be_told_is_read_when_the_run_s_settings_do_not_count_authors() -> None:
    received = _change_reply(approvals=[_author_approval() | {"authorship": "could_not_tell", "policy_version": None}])
    terms = run_terms()
    terms["run_settings"]["change_author_approvals"] = "not_counted"
    stage = run_reply(AssuranceReply.model_validate(received), received, RunTermsResponse.model_validate(terms))
    assert isinstance(stage.approvals, list) and len(stage.approvals) == 1
