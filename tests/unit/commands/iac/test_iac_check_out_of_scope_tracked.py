"""``iltero iac check`` at a stage the environment's policy leaves out of a run the server opened.

The plan stage's record leaves the pre-deploy and post-verify stages out, because the run settings do not expect
them. When either stage's job asks the server for a run token, the server answers that the run does not expect the
stage. When that answer and the record agree, the stage exits 0 and checks, writes, stores and uploads nothing. Any
disagreement stops the job. The server is the fake in ``test_iac_check_tracked.py``.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.car.report.words import LEFT_OUT_BECAUSE
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.prior import LeftOutStage, read_prior_or_left_out
from iltero.cloud.credentials import IdentityToken
from iltero.cloud.identity.job_identity import JobIdentity
from iltero.cloud.models.runs import StageNotExpectedResponse
from iltero.cloud.runs import not_expected
from iltero.core.exceptions import IntegrityError
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source
from tests.unit.cloud.conftest import (
    JOB_ID,
    RUN_ID,
    identity_token_with,
    json_response,
    not_expected_answer,
    runner_issues,
)
from tests.unit.commands.iac.test_iac_check_tracked import (
    _TOKENS,
    APPLY,
    NOT_PRODUCTION,
    PLAN,
    POST_DEPLOY,
    Tracked,
    _head,
    _terms,
)

# Run settings whose environment's policy needs neither the approval stage nor the reading back.
EXPECTED = ["plan", "post_deploy"]
LEFT_OUT: dict[str, Any] = {**NOT_PRODUCTION, "expected_stages": EXPECTED}
PRE_DEPLOY = ("--stage", "pre_deploy", "--plan", str(PLAN))
POST_VERIFY = ("--stage", "post_verify")
# Another run than the one the plan stage's record belongs to.
OTHER_RUN_ID = "0f6b1d7e-4c2a-4e8b-9d3f-5a7c2e1b8f40"
REASON = LEFT_OUT_BECAUSE["environment_policy"]


@pytest.fixture
def tracked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Tracked:
    """A tracked run whose plan stage has run under settings that leave out the pre-deploy and post-verify stages."""
    job = Tracked(tmp_path, monkeypatch, capsys)
    job.serve_terms(_terms(_head(job.project), **LEFT_OUT))
    code, output = job.tracked(stage=("--stage", "plan", "--plan", str(APPLY / "create.plan.json")))
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    _answer(job)
    return job


def _answer(tracked: Tracked, **changes: Any) -> dict[str, Any]:
    """Have the server answer the next token request that the run does not expect the stage."""
    body = not_expected_answer(**{"expected_stages": EXPECTED, "ci_identity": tracked.terms["ci_identity"], **changes})
    tracked.server.routes[("POST", _TOKENS)] = lambda request: json_response(200, body)
    return body


def _snapshot(tracked: Tracked) -> dict[str, bytes]:
    files = [path for name in ("out", "state") for path in sorted((tracked.tmp_path / name).rglob("*"))]
    return {str(path): path.read_bytes() for path in files if path.is_file()}


def _paths(tracked: Tracked, sent: int) -> list[str]:
    return [request.url.path for request in tracked.server.requests[sent:]]


@pytest.mark.parametrize(("stage", "word"), [(PRE_DEPLOY, "pre-deploy"), (POST_VERIFY, "post-verify")])
def test_a_stage_the_record_and_the_server_leave_out_exits_0_and_changes_nothing(
    tracked: Tracked, stage: tuple[str, ...], word: str
) -> None:
    _answer(tracked, stage=stage[1])
    before, sent = _snapshot(tracked), len(tracked.server.requests)
    code, output = tracked.tracked(stage=stage)
    assert code == ExitCode.OK, output
    assert (
        f"The server says run {RUN_ID} does not expect the {word} stage, and the record for unit root agrees" in output
    )
    assert f"{REASON}. Nothing was checked, added to the record, stored or uploaded." in output
    assert _snapshot(tracked) == before
    # Only the token request: no bundle, no reply, no store and no upload.
    assert _paths(tracked, sent) == [_TOKENS]


def test_the_message_states_no_verdict(tracked: Tracked) -> None:
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.OK, output
    words = set(re.findall(r"[a-z_]+", output.lower()))
    assert not words & {"met", "passed", "pass", "failed", "fail", "verdict"}


def test_the_json_object_keeps_the_check_s_shape_and_carries_no_verdict(tracked: Tracked) -> None:
    code, output = tracked.tracked("--format", "json", stage=PRE_DEPLOY)
    assert code == ExitCode.OK, output
    document = json.loads(output)
    record = tracked.tmp_path / "out" / "units" / "root" / "car.json"
    assert document == {
        "stage": "pre_deploy",
        "unit": "root",
        "run": {"id": RUN_ID, "opened_by": "server"},
        "in_scope": False,
        "record": str(record),
        "record_digest": document["record_digest"],
        "expected_stages": EXPECTED,
        "left_out_by": "environment_policy",
        "signing_keys_file": {"source": "given", "server_address": None},
        "server_time": "2026-09-16T18:30:00Z",
        "ci_job": {
            "provider": tracked.terms["ci_identity"]["provider"],
            "run_id": tracked.terms["ci_identity"]["ci_run_id"],
            "attempt": 1,
            "job_id": JOB_ID,
        },
        "exit_code": 0,
        "store": None,
        "upload": None,
    }
    assert document["record_digest"] == f"sha256:{hashlib.sha256(record.read_bytes()).hexdigest()}"
    assert not {"verdict", "evidence_status", "outcome"} & set(document)


def test_a_store_and_an_upload_asked_for_say_they_did_nothing(tracked: Tracked) -> None:
    sent = len(tracked.server.requests)
    code, output = tracked.tracked("--upload", "--store", stage=PRE_DEPLOY)
    assert code == ExitCode.OK, output
    assert "--store did nothing. The stage is out of scope and adds nothing to the record" in output
    assert "--upload did nothing. The stage is out of scope" in output
    assert _paths(tracked, sent) == [_TOKENS]


def test_a_store_and_an_upload_asked_for_are_reported_as_not_run_in_json(tracked: Tracked) -> None:
    code, output = tracked.tracked("--upload", "--store", "--format", "json", stage=PRE_DEPLOY)
    assert code == ExitCode.OK, output
    document = json.loads(output)
    for name in ("store", "upload"):
        assert document[name]["ran"] is False and document[name]["error"] is None
        assert "did nothing. The stage is out of scope" in document[name]["lines"][0]


def test_the_stage_s_files_are_not_read(tracked: Tracked) -> None:
    missing = tracked.tmp_path / "missing"
    files = ("--plan", str(missing / "plan.json"), "--saved-plan", str(missing / "plan.bin"))
    code, output = tracked.tracked(*files, "--apply-log", str(missing / "apply.ndjson"), stage=PRE_DEPLOY)
    assert code == ExitCode.OK, output


def test_the_server_s_warning_about_the_job_is_printed_and_the_stage_still_ends(tracked: Tracked) -> None:
    runner_issues(tracked.monkeypatch, {})
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.OK and "only the pipeline run and attempt were checked" in output


def test_a_run_token_for_a_stage_the_record_leaves_out_is_refused_and_changes_nothing(tracked: Tracked) -> None:
    tracked.serve_terms(_terms(_head(tracked.project), stage="pre_deploy", **NOT_PRODUCTION))
    tracked.server.routes[("POST", _TOKENS)] = lambda request: json_response(200, tracked.credentials())
    before = _snapshot(tracked)
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED, output
    assert "The record under --out leaves out the pre-deploy stage" in output and "issued a run token" in output
    assert _snapshot(tracked) == before


@pytest.mark.parametrize(
    ("changes", "said"),
    [
        ({"run_id": OTHER_RUN_ID}, f"record under --out belongs to run {RUN_ID}"),
        ({"stage": "post_verify"}, "but this job asked for the pre-deploy stage"),
        (
            {"expected_stages": ["plan", "post_deploy", "post_verify"]},
            "but the record under --out names plan, post_deploy",
        ),
    ],
    ids=["another run", "another stage", "other expected stages"],
)
def test_an_answer_that_disagrees_with_the_record_is_refused_and_changes_nothing(
    tracked: Tracked, changes: dict[str, Any], said: str
) -> None:
    _answer(tracked, **changes)
    before = _snapshot(tracked)
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED and said in output, output
    assert _snapshot(tracked) == before


def test_an_answer_for_another_job_is_an_attribution_failure(tracked: Tracked) -> None:
    identity = {**tracked.terms["ci_identity"], "ci_run_id": "1234567"}
    _answer(tracked, ci_identity=identity)
    before = _snapshot(tracked)
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.SOURCE_NOT_IDENTIFIED and "The server answered for" in output, output
    assert _snapshot(tracked) == before


def test_an_answer_with_an_upper_case_run_id_is_malformed(tracked: Tracked) -> None:
    _answer(tracked, run_id=RUN_ID.upper())
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.EVALUATOR_ERROR, output


@pytest.mark.parametrize(("status", "expected"), [(401, ExitCode.RECORD_NOT_SAVED), (200, ExitCode.EVALUATOR_ERROR)])
def test_a_refusal_or_a_malformed_answer_never_exits_0(tracked: Tracked, status: int, expected: ExitCode) -> None:
    body = {"error": "refused"} if status == 401 else {"kind": "StageNotExpected"}
    tracked.server.routes[("POST", _TOKENS)] = lambda request: json_response(status, body)
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == expected, output


def test_a_record_that_does_not_verify_is_refused_before_the_server_is_asked(tracked: Tracked) -> None:
    events = tracked.tmp_path / "out" / "units" / "root" / "plan" / "events.json"
    events.write_bytes(events.read_bytes() + b" ")
    sent = len(tracked.server.requests)
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED and "The record does not verify" in output, output
    assert _paths(tracked, sent) == []


def test_a_left_out_stage_whose_record_has_a_later_stage_is_refused_before_the_server_is_asked(
    tracked: Tracked,
) -> None:
    tracked.serve_terms(_terms(_head(tracked.project), stage="post_deploy", **LEFT_OUT))
    tracked.server.routes[("POST", _TOKENS)] = lambda request: json_response(200, tracked.credentials())
    code, output = tracked.tracked(stage=POST_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    sent = len(tracked.server.requests)
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.INVALID_INPUT and "which runs after the pre-deploy stage" in output, output
    assert _paths(tracked, sent) == []


def test_the_binding_refuses_a_record_that_leaves_the_stage_out_for_another_reason(
    tracked: Tracked, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The binding stands on its own: it holds the record's reason even when its reader did not."""
    layout = OutLayout(tracked.tmp_path / "out", "root")
    read = read_prior_or_left_out(layout, Stage.PRE_DEPLOY, IAC_CHANGE, signing_keys_source())
    assert isinstance(read, LeftOutStage)
    car = read.prior.car
    other = [item.model_copy(update={"reason": "not_supported"}) for item in car.out_of_scope]
    left_out = LeftOutStage(replace(read.prior, car=car.model_copy(update={"out_of_scope": other})), Stage.PRE_DEPLOY)
    answer = StageNotExpectedResponse.model_validate(
        not_expected_answer(expected_stages=EXPECTED, ci_identity=tracked.terms["ci_identity"])
    )
    monkeypatch.setattr(not_expected, "check_job", lambda environ, verified, identity: None)
    identity = JobIdentity(IdentityToken.from_text(identity_token_with({})), fetched=False, job_id=None)
    with pytest.raises(IntegrityError, match="because of the environment's policy, but the record under --out leaves"):
        not_expected.bind_out_of_scope({}, answer, identity, left_out, layout)


@pytest.fixture
def expected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Tracked:
    """A tracked run whose record expects every stage."""
    job = Tracked(tmp_path, monkeypatch, capsys)
    job.serve_terms(_terms(_head(job.project), **NOT_PRODUCTION))
    return job


def test_an_answer_that_the_plan_stage_is_not_expected_is_refused_and_writes_nothing(expected: Tracked) -> None:
    _answer(expected, stage="post_verify", expected_stages=["plan", "pre_deploy", "post_deploy"])
    code, output = expected.tracked()
    assert code == ExitCode.INTEGRITY_FAILED and "issued no run token" in output, output
    assert not (expected.tmp_path / "out").exists()


def test_an_answer_at_a_post_deploy_stage_with_no_record_is_refused_and_writes_nothing(expected: Tracked) -> None:
    _answer(expected, stage="post_verify", expected_stages=["plan", "pre_deploy", "post_deploy"])
    code, output = expected.tracked(stage=POST_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED and "issued no run token" in output, output
    assert not (expected.tmp_path / "out" / "units").exists()


def test_an_answer_that_a_stage_the_record_expects_is_not_expected_is_refused(expected: Tracked) -> None:
    code, output = expected.tracked(stage=("--stage", "plan", "--plan", str(APPLY / "create.plan.json")))
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    _answer(expected, expected_stages=["plan", "post_deploy", "post_verify"])
    before = _snapshot(expected)
    code, output = expected.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED and "issued no run token" in output, output
    assert _snapshot(expected) == before


def test_an_unlinked_project_refuses_a_left_out_stage_offline(tracked: Tracked) -> None:
    """Without a server to confirm it, a stage the record leaves out still stops with 5, and nothing is sent."""
    tracked.unlink()
    sent = len(tracked.server.requests)
    readings = ("--refresh-plan", str(APPLY / "create.plan.json")) * 2
    code, output = tracked.run(*readings, stage=POST_VERIFY)
    assert code == ExitCode.INVALID_INPUT and "does not expect a post-verify stage" in output, output
    assert REASON in output
    assert _paths(tracked, sent) == []


def test_a_pre_deploy_stage_the_record_leaves_out_needs_no_rendered_plan(tracked: Tracked) -> None:
    _answer(tracked, stage="pre_deploy")
    before = _snapshot(tracked)
    code, output = tracked.tracked(stage=("--stage", "pre_deploy"))
    assert code == ExitCode.OK and "does not expect the pre-deploy stage" in output, output
    assert _snapshot(tracked) == before


def test_local_is_refused_at_a_left_out_stage_before_the_server_is_asked(tracked: Tracked) -> None:
    sent, before = len(tracked.server.requests), _snapshot(tracked)
    code, output = tracked.tracked("--local", stage=PRE_DEPLOY)
    assert code == ExitCode.USAGE_ERROR and "--local" in output, output
    assert _paths(tracked, sent) == []
    assert _snapshot(tracked) == before
