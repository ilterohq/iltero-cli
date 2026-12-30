"""The CLI's writer reproduces, byte for byte, the contract's two sample runs of an infrastructure change.

Each run is one the server opened, against the CLI's own stand-in for the server, written with every file its record
cites. The first run applies a saved plan file in a later job, is approved, and passes every check at all four stages.
The second plans a change that fails two checks in an environment that only advises, and is closed after the plan stage.
The commit, the project tree and the clocks are fixed at what the records name.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from iltero.assurance.iac.run import plan_stage, post_deploy_stage, post_verify_stage, pre_deploy_stage
from iltero.assurance.run import attribution
from tests.conftest import TERRAFORM_FIXTURES
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.smoke.iac.test_written_tracked_vectors import BUNDLED_STORAGE_ENCRYPTED, DEPLOYED_ASSERTIONS, STARTERS
from tests.smoke.tracked_vectors import (
    COMMIT,
    TREE,
    approval_of,
    commit_review,
    deployment_review_of,
    starter_sources,
    tracked_terms,
    trust_the_vector_keys,
    vector_bundle,
)
from tests.unit.cloud.conftest import JOB_ID, json_response
from tests.unit.commands.iac.test_iac_check_tracked import Tracked
from tests.written_vectors import (
    assert_reproduced_with_its_files,
    assert_stage_records_agree,
    named_contract,
    on_its_platform,
    sample_record,
)

pytestmark = [requires_opa, pytest.mark.usefixtures("written_as_the_samples")]
MET_AND_CLOSED = "iac/tracked_run_met_and_closed.json"
FAILED_AT_PLAN = "iac/tracked_run_failed_at_plan_and_closed.json"
MET_AND_CLOSED_RUN_ID = "a3c8e5d2-1f47-4b09-9e6a-5d2b7c01f48e"
FAILED_AT_PLAN_RUN_ID = "7d2a64c1-3b9e-4f58-a1d6-9c0e5b8f2a37"
# The capture of the first run: the saved plan file, the plan rendered from it, the re-plan, the apply, the state it
# left and two readings after it. Terraform made it on 2026-12-15 between 16:02 and 16:08 UTC.
_CAPTURE = TERRAFORM_FIXTURES / "apply"
_SAVED_PLAN = _CAPTURE / "read-back-saved" / "tfplan"
_RENDERED = _CAPTURE / "read-back-saved.plan.json"
_REPLAN = _CAPTURE / "read-back-saved.replan.json"
_APPLY_LOG = _CAPTURE / "read-back-saved.apply.ndjson"
_STATE = _CAPTURE / "read-back-saved.state.json"
_REFRESH_1 = _CAPTURE / "read-back-saved.refresh-1.json"
_REFRESH_2 = _CAPTURE / "read-back-saved.refresh-2.json"
# The capture's own times: plan 16:02:05, re-plan 16:04:57, apply 16:06:48, readings 16:07:30 and 16:08:42. Each stage
# and each server answer falls between them.
_PLANNED_AT = "2026-12-15T16:02:20.000Z"
_PLAN_SERVER_TIME = "2026-12-15T16:02:25Z"
_RECORD_ACCEPTED_AT = "2026-12-15T16:02:45Z"
_COMMIT_REVIEW_AT = "2026-12-15T16:02:15Z"
_APPROVED_AT = "2026-12-15T16:03:20Z"
_DEPLOYMENT_REVIEWED_AT = "2026-12-15T16:05:40Z"
_REPLY_ISSUED_AT = "2026-12-15T16:06:05Z"
_PRE_DEPLOY_AT = "2026-12-15T16:06:15.000Z"
_POST_DEPLOY_SERVER_TIME = "2026-12-15T16:06:57Z"
_POST_DEPLOY_AT = "2026-12-15T16:07:00.000Z"
_POST_VERIFY_SERVER_TIME = "2026-12-15T16:09:00Z"
_POST_VERIFY_AT = "2026-12-15T16:09:10.000Z"
_REVIEW_STARTING_POINT_SET_AT = "2026-11-02T08:00:00Z"
_SERVER_TIMES = {
    "plan": _PLAN_SERVER_TIME,
    "pre_deploy": _REPLY_ISSUED_AT,
    "post_deploy": _POST_DEPLOY_SERVER_TIME,
    "post_verify": _POST_VERIFY_SERVER_TIME,
}
# Each stage's run token expires an hour after the server issued it.
_TOKEN_EXPIRES_AT = {
    "plan": "2026-12-15T17:02:25Z",
    "pre_deploy": "2026-12-15T17:06:05Z",
    "post_deploy": "2026-12-15T17:06:57Z",
    "post_verify": "2026-12-15T17:09:00Z",
}


def write_met_and_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> tuple[Path, list[bytes]]:
    """Run the four stages of the first run. Return the unit's record folder and the record as it stood after each
    stage."""
    monkeypatch.setattr(attribution, "head_commit", lambda repo, *, scratch: COMMIT)
    monkeypatch.setattr(attribution, "folder_tree", lambda repo, commit, directory, *, scratch: TREE)
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    job = Tracked(tmp_path, monkeypatch, capsys, evaluator=True)
    # After the stand-in job, which sets the plan stage's clock of its own.
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: _PLANNED_AT)
    monkeypatch.setattr(pre_deploy_stage, "now_rfc3339_milliseconds", lambda: _PRE_DEPLOY_AT)
    monkeypatch.setattr(post_deploy_stage, "now_rfc3339_milliseconds", lambda: _POST_DEPLOY_AT)
    monkeypatch.setattr(post_verify_stage, "now_rfc3339_milliseconds", lambda: _POST_VERIFY_AT)
    trust_the_vector_keys(monkeypatch)
    served = vector_bundle(starter_sources(*DEPLOYED_ASSERTIONS))
    job.serve(served.model_dump(mode="json", by_alias=True))
    unknown_reply = job.served_reply
    reply_route = ("POST", "/v1/assurance/replies")

    def reply(request: Any) -> Any:
        answer = unknown_reply()
        if answer["stage"] != "pre_deploy":
            return json_response(200, answer)
        asked = json.loads(request.content)
        plan = job.record().change.plan
        identity = job.terms["ci_identity"]
        apply_job = {
            "accepted_plan_stage_record": {
                "run_id": job.terms["run_id"],
                "change_digest": answer["scope"]["change_digest"],
                "plan_digest": plan.digest,
                "artifact_digest": plan.artifact_digest,
            },
            "apply_job": {
                "ci_run_id": identity["ci_run_id"],
                "ci_run_attempt": int(identity["ci_run_attempt"]),
                "ci_job_id": JOB_ID,
            },
            "approval_requirement": {"policy_version": "4", "required": True, "source": "environment_policy"},
            "reply_issued_at": _REPLY_ISSUED_AT,
            "flow": "apply_in_a_later_job",
            "pinned_plan_digest": plan.digest,
            "plan_age_limit": {"policy_version": "4", "seconds": 604800, "source": "environment_policy"},
            "plan_stage_record_accepted_at": _RECORD_ACCEPTED_AT,
            "received_plan_file_digest": asked["saved_plan_file_digest"],
            "rendered_plan": asked["rendered_plan"],
        }
        approval = approval_of(answer["scope"]["change_digest"], timestamp=_APPROVED_AT)
        review = deployment_review_of(job.terms["run_id"], timestamp=_DEPLOYMENT_REVIEWED_AT)
        review["bound_to"] = apply_job["apply_job"]
        reviewed = commit_review(COMMIT, identity["repository_id"]) | {"decided_at": _COMMIT_REVIEW_AT}
        reviewed["review_starting_point"] = reviewed["review_starting_point"] | {
            "set_at": _REVIEW_STARTING_POINT_SET_AT
        }
        return json_response(
            200,
            answer
            | {
                "issued_at": _REPLY_ISSUED_AT,
                "approvals": [approval, review],
                "apply_job_details": apply_job,
                "commit_review": reviewed,
                "verified_source": job.verified_source(),
            },
        )

    outputs: dict[str, str] = {}
    stage_records: list[bytes] = []
    unit = tmp_path / "out" / "units" / "root"
    saved = ("--plan", str(_RENDERED), "--saved-plan", str(_SAVED_PLAN))
    for stage, argv in (
        ("plan", ("--stage", "plan", *saved)),
        ("pre_deploy", ("--stage", "pre_deploy", *saved, "--replan", str(_REPLAN))),
        ("post_deploy", ("--stage", "post_deploy", *saved, "--apply-log", str(_APPLY_LOG), "--state", str(_STATE))),
        (
            "post_verify",
            ("--stage", "post_verify", "--refresh-plan", str(_REFRESH_1), "--refresh-plan", str(_REFRESH_2)),
        ),
    ):
        terms = tracked_terms(served, COMMIT, stage=stage, production=True)
        terms["run_id"] = MET_AND_CLOSED_RUN_ID
        terms["server_time"] = _SERVER_TIMES[stage]
        terms["expires_at"] = _TOKEN_EXPIRES_AT[stage]
        job.serve_terms(terms)
        job.server.routes[reply_route] = reply
        outputs[stage] = job.tracked(stage=argv)[1]
        assert (unit / "car.json").is_file(), outputs[stage]
        stage_records.append((unit / "car.json").read_bytes())
        assert set(json.loads(stage_records[-1])["stages"]) == set(outputs), outputs[stage]
    return unit, stage_records


def test_the_writer_reproduces_the_run_of_a_change_that_meets_every_check_and_is_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The platform and the contract these records name are the ones of the older sample of the same kind of run.
    vector = sample_record("iac/tracked_run_deployed.json")
    on_its_platform(vector)
    named_contract(monkeypatch, vector)
    unit, _ = write_met_and_closed(tmp_path, monkeypatch, capsys)
    assert_reproduced_with_its_files(unit, MET_AND_CLOSED)


def test_the_records_written_after_each_stage_of_the_run_agree_with_one_another(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    vector = sample_record("iac/tracked_run_deployed.json")
    on_its_platform(vector)
    named_contract(monkeypatch, vector)
    _, stage_records = write_met_and_closed(tmp_path, monkeypatch, capsys)
    assert len(stage_records) == 4
    assert_stage_records_agree(stage_records)


# The second run: the server's clock when it issues the plan stage's token, and when the stage observes the plan.
_FAILED_SERVER_TIME = "2026-12-01T14:20:10Z"
_FAILED_PLANNED_AT = "2026-12-01T14:20:31.482Z"
_FAILED_EXPIRES_AT = "2026-12-01T15:20:10Z"
_STAGING = "staging"


def write_failed_at_plan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Path:
    """Run the plan stage of the second run, in an environment that advises and does not enforce, and return the unit's
    record folder. The run's other stages never report."""
    monkeypatch.setattr(attribution, "head_commit", lambda repo, *, scratch: COMMIT)
    monkeypatch.setattr(attribution, "folder_tree", lambda repo, commit, directory, *, scratch: TREE)
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    job = Tracked(tmp_path, monkeypatch, capsys, evaluator=True)
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: _FAILED_PLANNED_AT)
    trust_the_vector_keys(monkeypatch)
    served = vector_bundle(
        [
            *starter_sources(*STARTERS, *(each for each in DEPLOYED_ASSERTIONS if each not in STARTERS)),
            BUNDLED_STORAGE_ENCRYPTED,
        ]
    )
    job.serve(served.model_dump(mode="json", by_alias=True))
    terms = tracked_terms(served, COMMIT, stage="plan", production=False)
    terms["run_id"] = FAILED_AT_PLAN_RUN_ID
    terms["server_time"] = _FAILED_SERVER_TIME
    terms["expires_at"] = _FAILED_EXPIRES_AT
    terms["run_settings"]["environment_key"] = _STAGING
    terms["run_settings"]["policy"]["enforcement_mode"] = "advisory"
    terms["ci_identity"]["environment"] = _STAGING
    terms["ci_identity"]["subject"] = "repo:acme/app:environment:staging"
    job.serve_terms(terms)
    plan = TERRAFORM_FIXTURES / "plan-create.json"
    _, output = job.run("--environment", _STAGING, stage=("--stage", "plan", "--plan", str(plan)))
    unit = tmp_path / "out" / "units" / "root"
    assert (unit / "car.json").is_file(), output
    return unit


def test_the_writer_reproduces_the_run_of_a_change_that_fails_two_checks_at_its_plan_and_is_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The platform and the contract these records name are the ones of the older sample of the same kind of run.
    vector = sample_record("iac/tracked_run.json")
    on_its_platform(vector)
    named_contract(monkeypatch, vector)
    assert_reproduced_with_its_files(write_failed_at_plan(tmp_path, monkeypatch, capsys), FAILED_AT_PLAN)
