"""The parts only the server holds enter an evaluation input through the redaction policy, or the stage stops."""

from __future__ import annotations

import dataclasses
from typing import Any

import pytest
from iltero_schemas.models.common.commit_review import CommitReview
from iltero_schemas.models.common.reference_time import ReferenceTime, ReferenceTimeSource
from iltero_schemas.models.common.server_held_parts import Approval, VerifiedSource
from pydantic import TypeAdapter

from iltero.assurance.context.server_reply import redacted_reply
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.server_reply import NO_REPLY, kept_apply_job_details, kept_part
from iltero.core.exceptions import IntegrityError, InvalidInputError

POLICY = policy_from_config(None)
APPROVAL = {
    "id": "approval-1",
    "actor": {"provider": "github", "id": "4242", "account_kind": "user"},
    "roles": [],
    "status": "approved",
    "subject": {"kind": "run", "id": "5f0c3a2e-7b1d-4c9a-8e2f-1a2b3c4d5e6f"},
    "method": "ci_deployment_review",
    "bound_to": {"ci_run_id": "9001", "ci_run_attempt": 1, "ci_job_id": "deploy"},
    "independence": "independent",
    "authorship": "could_not_tell",
    "policy_version": None,
    "timestamp": "2026-09-16T18:40:00Z",
    "reviewer_configuration": {"outcome": "no_reviewers_required", "read_at": "2026-09-16T18:40:00Z"},
}


def test_reply_the_policy_hides_nothing_in_pass_unchanged() -> None:
    reply = dataclasses.replace(NO_REPLY, approvals=[Approval.model_validate(APPROVAL)])
    tree, report = redacted_reply(reply, POLICY, apply_job=False)
    assert tree == reply.parts(apply_job=False) and report.redacted == []


def test_a_fact_that_looks_like_a_secret_stops_the_stage_and_names_where() -> None:
    """A hidden value would leave an item the contract refuses, so the CLI stops rather than check altered reply."""
    secret = Approval.model_validate(APPROVAL | {"id": "ilt_" + "a" * 20})
    with pytest.raises(InvalidInputError, match="looks like a secret at approvals"):
        redacted_reply(dataclasses.replace(NO_REPLY, approvals=[secret]), POLICY, apply_job=False)


REPOSITORY = {"host": "github", "instance": "github.com", "repository_id": "7001"}
COMMIT = "c84e7a1" + "0" * 33
READING = {
    "host_reading_id": "5f0c3a2e-7b1d-4c9a-8e2f-1a2b3c4d5e6f",
    "host_reading_digest": "sha256:" + "9" * 64,
    "decided_at": "2026-09-16T18:29:00Z",
    "repository": REPOSITORY,
    "head_commit": COMMIT,
    "written_by": {"__unknown": True, "reason": "not_supplied_by_the_server"},
}
UNKNOWN = {"__unknown": True, "reason": "not_supplied_by_the_server"}


NOT_READ = {"__unknown": True, "reason": "not_read_by_the_stage"}
INPUT = "sha256:" + "4" * 64


def _events(*sources: tuple[str | None, str | None]) -> list[dict[str, Any]]:
    """Events, each as ``(input digest, reply source)``."""
    return [{"provenance": {"input_digest": read, "served_by": source}} for read, source in sources]


REPLY = NO_REPLY.parts(apply_job=False) | {"approvals": [APPROVAL], "commit_review": READING | {"outcome": "reviewed"}}


@pytest.mark.parametrize(
    "events",
    [_events(), _events((None, None)), _events((INPUT, None))],
    ids=["no evaluation", "an evaluation that read no input", "an input that carries no reply"],
)
def test_a_stage_none_of_whose_evaluations_read_its_reply_keeps_the_marker_that_says_so(
    events: list[dict[str, Any]],
) -> None:
    assert kept_part(REPLY, "approvals", events) == NOT_READ
    assert kept_part(REPLY, "commit_review", events) == NOT_READ


def test_a_stage_that_reads_nothing_of_the_reply_keeps_the_unknown_marker_whatever_its_inputs_held() -> None:
    events = _events((INPUT, "none"))
    assert kept_part(REPLY, "approvals", events) == UNKNOWN
    assert kept_part(REPLY, "commit_review", events) == UNKNOWN


def test_a_stage_whose_evaluations_read_server_held_parts_keep_each_part_whole_as_its_inputs_held_it() -> None:
    events = _events((INPUT, "none"), (INPUT, "server"))
    review = READING | {"outcome": "no_review_starting_point"}
    reply = NO_REPLY.parts(apply_job=False) | {"approvals": [APPROVAL], "commit_review": review}
    assert kept_part(reply, "approvals", events) == [APPROVAL]
    assert kept_part(reply, "commit_review", events) == review
    assert kept_part(NO_REPLY.parts(apply_job=False), "approvals", events) == UNKNOWN


# The details of the apply job as an input holds them; the stage keeps them only when a check read the server's reply.
APPLY_JOB = {"flow": "plan_and_apply_in_one_job"}


def test_a_stage_keeps_the_apply_job_s_details_its_inputs_held_when_a_check_read_the_server_s_reply() -> None:
    events = _events((INPUT, "none"), (INPUT, "server"))
    assert kept_apply_job_details({"apply_job_details": APPLY_JOB}, events) == APPLY_JOB


@pytest.mark.parametrize(
    "sources",
    [((None, None),), ((INPUT, "none"),), ((None, "server"),)],
    ids=["read no input", "read no server", "read the server's reply in no input"],
)
def test_a_stage_that_reads_no_reply_keeps_the_apply_job_s_details_as_unknown_never_as_not_read(
    sources: tuple[tuple[str | None, str | None], ...],
) -> None:
    assert kept_apply_job_details({"apply_job_details": APPLY_JOB}, _events(*sources)) == UNKNOWN


SERVED_REVIEW: Any = TypeAdapter(CommitReview).validate_python(READING | {"outcome": "no_review_starting_point"})


def _at(value: str, source: ReferenceTimeSource = "runner_clock") -> ReferenceTime:
    """A stage's reference time ``value``, read from ``source``."""
    return ReferenceTime(value=value, source=source)


@pytest.mark.parametrize("source", ["runner_clock", "server"])
@pytest.mark.parametrize("value", ["2026-09-16T18:29:00.000Z", "2026-09-16T18:30:00.000Z"])
def test_a_review_decided_by_the_stage_s_reference_time_is_read(value: str, source: ReferenceTimeSource) -> None:
    dataclasses.replace(NO_REPLY, commit_review=SERVED_REVIEW).check_decided_by(_at(value, source))


def test_a_review_decided_after_the_runner_s_reference_time_stops_the_stage_with_9() -> None:
    reply = dataclasses.replace(NO_REPLY, commit_review=SERVED_REVIEW)
    with pytest.raises(IntegrityError, match="Check that the runner's clock is right"):
        reply.check_decided_by(_at("2026-09-16T18:28:59.999Z"))


def test_a_review_decided_after_the_server_s_reference_time_stops_the_stage_with_9() -> None:
    reply = dataclasses.replace(NO_REPLY, commit_review=SERVED_REVIEW)
    with pytest.raises(IntegrityError, match="which the server gave with its reply") as raised:
        reply.check_decided_by(_at("2026-09-16T18:28:59.999Z", "server"))
    assert "runner's clock" not in str(raised.value)


def test_the_marker_was_decided_at_no_time() -> None:
    NO_REPLY.check_decided_by(_at("2000-01-01T00:00:00.000Z"))


def test_a_git_reference_named_like_an_assignment_is_not_read_as_a_credential() -> None:
    definition = {"repository": "acme/infra", "path": "ci/deploy.yml", "ref": "token=refresh", "commit": COMMIT}
    verified = VerifiedSource.model_validate(
        {
            "commit": COMMIT,
            "ci_provider": "github_actions",
            "ci_instance": "github.com",
            "repository_id": "7001",
            "ci_run_id": "9001",
            "ci_run_attempt": 1,
            "repository": "acme/infra",
            "pipeline_definition": definition,
            "job_definition": definition,
            "job_definition_admitted_by_protected_tag": None,
        }
    )
    tree, report = redacted_reply(dataclasses.replace(NO_REPLY, verified_source=verified), POLICY, apply_job=False)
    assert tree["verified_source"]["job_definition"]["ref"] == "token=refresh" and report.redacted == []
