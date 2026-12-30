"""``iltero iac check --stage post_verify`` in a run the server opened: held to the run settings, and uploaded.

The server is the same fake as in ``test_iac_check_tracked.py``. The readings are the real ones taken after the
fixture apply, after a managed file was edited, so the drift check finds one resource that drifted.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.assertions import NO_DRIFT_ID
from iltero_schemas.canonical import digest
from iltero_schemas.canonical.common.assertion_set import required_assertion_digest
from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.iac.run import plan_stage, post_deploy_stage, post_verify_stage
from iltero.cloud.credentials import RunToken
from iltero.cloud.submit import upload_stage
from iltero.core.exit_codes import ExitCode
from tests.plan_digests import served_digests
from tests.unit.cloud.conftest import RUN_ID, RUN_TOKEN_VALUE
from tests.unit.cloud.signing import DESCRIPTOR
from tests.unit.commands.iac.test_iac_check_post_verify import (
    AFTER_THE_READINGS,
    BEFORE_THE_APPLY,
    DRIFTED,
    POST_DEPLOY,
    QUIET,
    REFRESH,
    RIGHT_AFTER_THE_APPLY,
    post_verify,
)
from tests.unit.commands.iac.test_iac_check_tracked import APPROVAL_LEFT_OUT_BY_POLICY, PLAN, Tracked, _head, _terms


@pytest.fixture
def tracked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Tracked:
    """A tracked run, outside production, whose policy leaves out the approval stage. Its plan and post-deploy stages
    have run, and it is now at post-verify."""
    job = Tracked(tmp_path, monkeypatch, capsys)
    monkeypatch.setattr(post_verify_stage, "resolve_opa", lambda override: None)
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: BEFORE_THE_APPLY)
    monkeypatch.setattr(post_deploy_stage, "now_rfc3339_milliseconds", lambda: RIGHT_AFTER_THE_APPLY)
    monkeypatch.setattr(post_verify_stage, "now_rfc3339_milliseconds", lambda: AFTER_THE_READINGS)
    for stage in ("plan", "post_deploy"):
        job.serve_terms(_terms(_head(job.project), stage=stage, **APPROVAL_LEFT_OUT_BY_POLICY))
        argv = ("--stage", "plan", "--plan", str(REFRESH / "verified.plan.json")) if stage == "plan" else POST_DEPLOY
        code, output = job.tracked(stage=argv)
        assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    job.serve_terms(_terms(_head(job.project), stage="post_verify", **APPROVAL_LEFT_OUT_BY_POLICY))
    return job


def test_post_verify_extends_the_tracked_record(tracked: Tracked) -> None:
    code, output = tracked.tracked(stage=post_verify(*DRIFTED))
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    car = tracked.record()
    assert Stage.POST_VERIFY in car.stages and car.change.drift_check is not None
    assert car.stages[Stage.POST_VERIFY].coverage.assertions_required.origin == "server_pinned"
    assert NO_DRIFT_ID in {event.assertion.id for event in car.events}
    # Each reading is named by its digest keyed for the run.
    first, second = (digest((REFRESH / name).read_bytes()) for name in DRIFTED)
    check = car.change.drift_check
    keyed = served_digests()
    assert (check.first_reading_digest, check.second_reading_digest) == (
        keyed.given_file(first),
        keyed.given_file(second),
    )


def test_upload_at_post_verify_also_sends_the_identities_read_back(tracked: Tracked) -> None:
    server = tracked.accept_uploads()
    code, output = tracked.tracked("--upload", stage=post_verify(*DRIFTED))
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    paths = [request.url.path for request in server.requests]
    assert paths == ["/v1/assurance/resource/identities", "/v1/assurance/records", "/v1/assurance/events"]
    sent: dict[str, Any] = json.loads(server.requests[0].content)
    assert sent["sources"]["read_from"] == "refresh_plan"
    # In a run the server opened, the second reading's file is named by its digest keyed for the run.
    assert sent["sources"]["state"]["digest"] == served_digests().given_file(
        digest((REFRESH / DRIFTED[1]).read_bytes())
    )


def test_resource_identities_edited_after_the_stage_are_never_sent(tracked: Tracked) -> None:
    code, output = tracked.tracked(stage=post_verify(*DRIFTED))
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    kept = tracked.tmp_path / "out" / "units" / "root" / "post_verify" / "resource-identities.json"
    kept.write_bytes(kept.read_bytes().replace(b'"refresh_plan"', b'"state_file"'))
    server = tracked.accept_uploads()
    report = upload_stage(
        server.transport(),
        RunToken(RUN_TOKEN_VALUE),
        out_dir=tracked.tmp_path / "out",
        unit="root",
        stage=Stage.POST_VERIFY,
        run_id=RUN_ID,
        attempt=1,
        reply_digest=None,
    )
    assert report.exit_code == ExitCode.INTEGRITY_FAILED
    assert "/v1/assurance/resource/identities" not in [request.url.path for request in server.requests]


def test_run_settings_without_the_drift_check_are_refused(tracked: Tracked) -> None:
    owed = [(a.id, a.version, a.digest) for a in DESCRIPTOR.assertions if a.id != NO_DRIFT_ID]
    pins = {
        **APPROVAL_LEFT_OUT_BY_POLICY,
        "required_assertions": [dict(zip(("id", "version", "digest"), item, strict=True)) for item in owed],
        "required_assertion_digest": required_assertion_digest(owed),
    }
    tracked.serve_terms(_terms(_head(tracked.project), stage="post_verify", **pins))
    code, output = tracked.tracked(stage=post_verify(*DRIFTED))
    assert code == ExitCode.INTEGRITY_FAILED and f"do not include {NO_DRIFT_ID}" in output


def test_a_tracked_run_refuses_to_waive_the_drift_check(tracked: Tracked) -> None:
    code, output = tracked.tracked("--no-fail-on-difference", stage=post_verify(*DRIFTED))
    assert code == ExitCode.USAGE_ERROR and "A run the server opened does not accept" in output


def test_identities_read_back_that_differ_from_the_deployment_s_are_a_kept_difference_not_a_warning(
    tracked: Tracked,
) -> None:
    tracked.accept_uploads(identity=("conflict", None))
    code, output = tracked.tracked("--upload", stage=post_verify(*DRIFTED))
    assert code == ExitCode.COVERAGE_GAP, output
    assert "beside the deployment's resource identities document" in output
    assert "already keeps a different result" not in output


def test_other_identities_read_back_in_the_same_attempt_are_a_warning(tracked: Tracked) -> None:
    tracked.accept_uploads("identity", identity=("conflict", None))
    code, output = tracked.tracked("--upload", stage=post_verify(*DRIFTED))
    assert code == ExitCode.COVERAGE_GAP, output
    assert "already keeps a different result for the resource identities document read back" in output


@pytest.mark.parametrize("reason", ["deployment_not_recorded", "post_verify_window_closed", "another_deployment_began"])
def test_a_post_verify_record_the_server_refuses_exits_7_like_other_refusals(tracked: Tracked, reason: str) -> None:
    tracked.accept_uploads(record=("rejected", reason))
    code, output = tracked.tracked("--upload", stage=post_verify(*DRIFTED))
    assert code == ExitCode.RECORD_NOT_SAVED and reason in output


def test_identities_read_back_the_server_already_keeps_need_no_line(tracked: Tracked) -> None:
    tracked.accept_uploads(identity=("duplicate", None))
    code, output = tracked.tracked("--upload", stage=post_verify(*DRIFTED))
    assert code == ExitCode.COVERAGE_GAP, output
    assert "beside the deployment's resource identities document" not in output


def test_a_post_verify_record_naming_another_deployment_exits_9(tracked: Tracked) -> None:
    tracked.accept_uploads(record=("rejected", "deployment_differs_from_post_deploy"))
    code, output = tracked.tracked("--upload", stage=post_verify(*DRIFTED))
    assert code == ExitCode.INTEGRITY_FAILED and "names a different deployment" in output


def test_the_pre_deploy_stage_refuses_the_post_verify_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The pre-deploy stage runs only in a tracked run, so its options are checked there."""
    job = Tracked(tmp_path, monkeypatch, capsys)
    job.follow_requests()
    planned, output = job.tracked()
    assert planned in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    code, output = job.tracked(
        stage=("--stage", "pre_deploy", "--plan", str(PLAN), "--refresh-plan", str(REFRESH / QUIET[0]))
    )
    assert code == ExitCode.USAGE_ERROR and "--refresh-plan" in output, output
