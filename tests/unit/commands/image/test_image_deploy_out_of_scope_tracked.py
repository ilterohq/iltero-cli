"""``iltero image check --stage post_verify`` in an image deploy run whose environment's policy leaves that stage out.

The pre-deploy stage's record leaves the post-verify stage out, because the run settings do not expect it. When the
post-verify job asks the server for a run token, the server answers that the run does not expect the stage. When that
answer and the record agree, the stage exits 0 and checks, writes, stores and uploads nothing. Any disagreement stops
the job. The server is the fake in ``test_image_deploy_tracked.py``.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes

from iltero import cli
from iltero.assurance.car.report.words import LEFT_OUT_BECAUSE
from iltero.cloud.artifacts import store as artifact_store_module
from iltero.core.exit_codes import ExitCode
from tests.conftest import git_project
from tests.unit.assurance.image.deploy.adapters.kubernetes.test_reader import CLUSTER_ID
from tests.unit.cloud.conftest import JOB_ID, RUN_ID, json_response, not_expected_answer, runner_issues
from tests.unit.commands.image.test_image_deploy import IMAGE, reading
from tests.unit.commands.image.test_image_deploy_tracked import (
    _TOKENS,
    ALL_STAGES,
    Deployment,
    deployment_terms,
)

# Run settings whose environment's policy does not need the post-verify stage.
EXPECTED = ["pre_deploy", "post_deploy"]
POST_VERIFY = "post_verify"
OTHER_RUN_ID = "0f6b1d7e-4c2a-4e8b-9d3f-5a7c2e1b8f40"
REASON = LEFT_OUT_BECAUSE["environment_policy"]
READING = reading("deployment-rolled-out")


@pytest.fixture
def deployment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Deployment:
    """An image deploy run whose pre-deploy and post-deploy stages ran under settings that leave post-verify out."""
    job = Deployment(tmp_path, monkeypatch, capsys)
    job.expected_stages = list(EXPECTED)
    code, output = job.pre_deploy()
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    code, output = job.check("post_deploy", "--image", IMAGE)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    _answer(job)
    return job


def _answer(deployment: Deployment, **changes: Any) -> dict[str, Any]:
    """Have the server answer the next token request that the run does not expect the stage."""
    identity = deployment_terms(deployment.commit, EXPECTED)["ci_identity"]
    fields = {"stage": POST_VERIFY, "expected_stages": EXPECTED, "ci_identity": identity, **changes}
    body = not_expected_answer(**fields)
    deployment.server.routes[("POST", _TOKENS)] = lambda request: json_response(200, body)
    return body


def _snapshot(deployment: Deployment) -> dict[str, bytes]:
    files = [path for name in ("out", "state") for path in sorted((deployment.tmp_path / name).rglob("*"))]
    return {str(path): path.read_bytes() for path in files if path.is_file()}


def _paths(deployment: Deployment, sent: int) -> list[str]:
    return [request.url.path for request in deployment.server.requests[sent:]]


def test_a_post_verify_stage_the_record_and_the_server_leave_out_exits_0_and_changes_nothing(
    deployment: Deployment,
) -> None:
    before, sent = _snapshot(deployment), len(deployment.server.requests)
    code, output = deployment.check(POST_VERIFY, *READING)
    assert code == ExitCode.OK, output
    text = " ".join(output.split())
    assert f"The server says run {RUN_ID} does not expect the post-verify stage, and the record for unit root" in text
    assert f"{REASON}. Nothing was checked, added to the record, stored or uploaded." in text
    assert _snapshot(deployment) == before
    # Only the token request: no bundle, no reply, no store and no upload.
    assert _paths(deployment, sent) == [_TOKENS]


def test_the_stage_s_files_are_neither_needed_nor_read(deployment: Deployment) -> None:
    code, output = deployment.check(POST_VERIFY)
    assert code == ExitCode.OK, output
    missing = deployment.tmp_path / "missing"
    files = (
        "--cluster-id",
        CLUSTER_ID,
        "--workload-before-pods-listing",
        str(missing / "before.json"),
        "--workload-after-pods-listing",
        str(missing / "after.json"),
        "--pods",
        str(missing / "pods.json"),
        "--pod-owners",
        str(missing / "owners.json"),
    )
    code, output = deployment.check(POST_VERIFY, *files)
    assert code == ExitCode.OK, output


def test_the_json_object_is_the_out_of_scope_object(deployment: Deployment) -> None:
    code, output = deployment.check(POST_VERIFY, *READING, "--format", "json")
    assert code == ExitCode.OK, output
    document = json.loads(output)
    record = deployment.tmp_path / "out" / "units" / "root" / "car.json"
    assert document["in_scope"] is False and document["stage"] == POST_VERIFY and document["exit_code"] == 0
    assert document["run"] == {"id": RUN_ID, "opened_by": "server"} and document["expected_stages"] == EXPECTED
    assert document["record"] == str(record) and document["left_out_by"] == "environment_policy"
    assert document["ci_job"]["job_id"] == JOB_ID
    assert not {"verdict", "evidence_status", "outcome"} & set(document)


def test_a_store_and_an_upload_asked_for_say_they_did_nothing_and_reach_no_store(
    deployment: Deployment, monkeypatch: pytest.MonkeyPatch
) -> None:
    def never(*args: object, **kwargs: object) -> None:
        raise AssertionError("an out-of-scope stage needs no storage")

    monkeypatch.setattr(artifact_store_module, "storage_for", never)
    sent = len(deployment.server.requests)
    code, output = deployment.check(POST_VERIFY, *READING, "--store", "--upload")
    assert code == ExitCode.OK, output
    text = " ".join(output.split())
    assert "--store did nothing. The stage is out of scope and adds nothing to the record" in text
    assert "--upload did nothing. The stage is out of scope" in text
    assert _paths(deployment, sent) == [_TOKENS]


def test_the_server_s_warning_about_the_job_is_printed_and_the_stage_still_ends(deployment: Deployment) -> None:
    runner_issues(deployment.monkeypatch, {})
    code, output = deployment.check(POST_VERIFY, *READING)
    assert code == ExitCode.OK and "only the pipeline run and attempt were checked" in output


def test_a_run_token_for_a_stage_the_record_leaves_out_is_refused_and_changes_nothing(deployment: Deployment) -> None:
    # A server whose run now expects the post-verify stage issues a token for it.
    deployment.expected_stages = list(ALL_STAGES)
    deployment.server.routes[("POST", _TOKENS)] = deployment.token
    before, sent = _snapshot(deployment), len(deployment.server.requests)
    code, output = deployment.check(POST_VERIFY, *READING)
    assert code == ExitCode.INTEGRITY_FAILED, output
    assert "The record under --out leaves out the post-verify stage" in output and "issued a run token" in output
    assert _snapshot(deployment) == before
    assert _paths(deployment, sent) == [_TOKENS]


@pytest.mark.parametrize(
    ("changes", "said"),
    [
        ({"run_id": OTHER_RUN_ID}, f"record under --out belongs to run {RUN_ID}"),
        # A run of a stack's stages, so the answer model accepts another stage than the one asked for.
        ({"stage": "pre_deploy", "expected_stages": ["plan", "post_deploy"]}, "but this job asked for the post-verify"),
        # A run of a stack's stages: the answer model accepts it, and the binding refuses it.
        ({"expected_stages": ["plan", "post_deploy"]}, "but the record under --out names pre_deploy, post_deploy"),
    ],
    ids=["another run", "another stage", "other expected stages"],
)
def test_an_answer_that_disagrees_with_the_record_is_refused_and_changes_nothing(
    deployment: Deployment, changes: dict[str, Any], said: str
) -> None:
    _answer(deployment, **changes)
    before = _snapshot(deployment)
    code, output = deployment.check(POST_VERIFY, *READING)
    assert code == ExitCode.INTEGRITY_FAILED and said in " ".join(output.split()), output
    assert _snapshot(deployment) == before


def test_an_answer_for_another_job_is_an_attribution_failure(deployment: Deployment) -> None:
    identity = {**deployment_terms(deployment.commit, EXPECTED)["ci_identity"], "ci_run_id": "1234567"}
    _answer(deployment, ci_identity=identity)
    before = _snapshot(deployment)
    code, output = deployment.check(POST_VERIFY, *READING)
    assert code == ExitCode.SOURCE_NOT_IDENTIFIED and "The server answered for" in output, output
    assert _snapshot(deployment) == before


@pytest.mark.parametrize(
    ("status", "expected"),
    [(400, ExitCode.EVALUATOR_ERROR), (401, ExitCode.RECORD_NOT_SAVED), (200, ExitCode.EVALUATOR_ERROR)],
)
def test_a_refusal_or_a_malformed_answer_never_exits_0(deployment: Deployment, status: int, expected: ExitCode) -> None:
    body = {"error": "refused"} if status == 401 else {"kind": "StageNotExpected"}
    deployment.server.routes[("POST", _TOKENS)] = lambda request: json_response(status, body)
    code, output = deployment.check(POST_VERIFY, *READING)
    assert code == expected, output


def test_a_record_that_does_not_verify_is_refused_before_the_server_is_asked(deployment: Deployment) -> None:
    events = deployment.tmp_path / "out" / "units" / "root" / "post_deploy" / "events.json"
    events.write_bytes(events.read_bytes() + b" ")
    sent = len(deployment.server.requests)
    code, output = deployment.check(POST_VERIFY, *READING)
    assert code == ExitCode.INTEGRITY_FAILED and "The record does not verify" in output, output
    assert _paths(deployment, sent) == []


def test_a_record_that_leaves_the_post_deploy_stage_out_never_ends_with_0(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An image deploy run's policy may leave only the post-verify stage out. A record edited to leave post-deploy out
    is refused (exit 5), and nothing is asked for."""
    job = Deployment(tmp_path, monkeypatch, capsys)
    job.expected_stages = list(EXPECTED)
    code, output = job.pre_deploy()
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    car_file = tmp_path / "out" / "units" / "root" / "car.json"
    car = json.loads(car_file.read_bytes())
    car["expected_stages"] = ["pre_deploy"]
    car["out_of_scope"] = [
        {"stage": "post_deploy", "reason": "environment_policy", "declared_in": None},
        *car["out_of_scope"],
    ]
    car_file.write_bytes(canonical_bytes(car))
    sent = len(job.server.requests)
    code, output = job.check("post_deploy", "--image", IMAGE)
    # The contract refuses the record when it is read, before anything is asked for.
    assert code == ExitCode.INVALID_INPUT, output
    assert "an environment's policy can leave out only the post-verify stage" in " ".join(output.split())
    assert _paths(job, sent) == []


def test_an_unlinked_project_refuses_a_left_out_stage_offline(deployment: Deployment) -> None:
    """Without a server to confirm it, a stage the record leaves out still stops with 5, and nothing is sent."""
    unlinked = git_project(deployment.tmp_path / "unlinked", "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED")
    deployment.monkeypatch.chdir(unlinked)
    sent = len(deployment.server.requests)
    code, output = deployment.check(POST_VERIFY, *READING, application=())
    assert code == ExitCode.INVALID_INPUT and "does not expect a post-verify stage" in output, output
    assert _paths(deployment, sent) == []


def _in_scope(deployment: Deployment, *argv: str) -> tuple[int, str]:
    unit = str(deployment.tmp_path / "out" / "units" / "root")
    deployment.monkeypatch.setattr(sys, "argv", ["iltero", "record", "scope", unit, *argv])
    code = cli._run()
    captured = deployment.capsys.readouterr()
    return code, captured.out + captured.err


def test_record_scope_answers_for_an_image_deployment_record(deployment: Deployment) -> None:
    """A pipeline asks the record which stages it expects, for an image deployment as for an IaC change."""
    code, output = _in_scope(deployment, "--stage", POST_VERIFY)
    assert code == ExitCode.NO_MATCH and REASON in " ".join(output.split()), output
    code, output = _in_scope(deployment, "--stage", "post_deploy")
    assert code == ExitCode.OK, output
    code, output = _in_scope(deployment, "--stage", POST_VERIFY, "--format", "json")
    assert code == ExitCode.NO_MATCH and json.loads(output)["in_scope"] is False, output
