"""``iltero iac check --stage post_verify`` end to end, with the real pinned evaluator.

The plan stage, the post-deploy stage and then the post-verify stage run on one real apply and real refresh-only
readings of what it left. The built-in drift check passes when nothing drifted, and fails when a managed file was
edited after the apply. Either way the record verifies and replays.
"""

from __future__ import annotations

import dataclasses
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from iltero_schemas.assertions import NO_DRIFT_ID
from iltero_schemas.change_types.iac.change import IacChange
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR

from iltero import cli
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.session import replay_record
from iltero.assurance.car.stage_inputs import stage_inputs
from iltero.assurance.car.verified import verify_record
from iltero.assurance.iac.run import plan_stage, post_deploy_stage, post_verify_stage
from iltero.core.exit_codes import ExitCode
from tests.conftest import git_project
from tests.signing_keys_helper import signing_keys_source
from tests.smoke.conftest import OVERRIDE, requires_opa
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

pytestmark = requires_opa
Run = Callable[..., int]


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    project = git_project(tmp_path / "project", "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED")
    monkeypatch.chdir(project)
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: BEFORE_THE_APPLY)
    monkeypatch.setattr(post_deploy_stage, "now_rfc3339_milliseconds", lambda: RIGHT_AFTER_THE_APPLY)
    monkeypatch.setattr(post_verify_stage, "now_rfc3339_milliseconds", lambda: AFTER_THE_READINGS)
    if OVERRIDE:  # the root fixtures clear it; the command reads it as a setting
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)

    def _run(*argv: str) -> int:
        out = str(tmp_path / "out")
        monkeypatch.setattr(sys, "argv", ["iltero", "--scratch-dir", str(tmp_path / "state"), *argv, "--out", out])
        code = cli._run()
        capsys.readouterr()
        return code

    return _run


def _deployed(run: Run) -> None:
    run("iac", "check", "--stage", "plan", "--plan", str(REFRESH / "verified.plan.json"))
    assert run("iac", "check", *POST_DEPLOY) in (ExitCode.OK, ExitCode.COVERAGE_GAP)


def _drift_status(tmp_path: Path) -> str:
    car = load_record(tmp_path / "out" / "units" / "root").car
    (event,) = [e for e in car.events if e.assertion.id == NO_DRIFT_ID]
    return event.evaluation.status


def test_readings_with_nothing_changed_pass_the_drift_check(run: Run, tmp_path: Path) -> None:
    _deployed(run)
    assert run("iac", "check", *post_verify(*QUIET)) == ExitCode.OK
    assert _drift_status(tmp_path) == "pass"


def test_a_resource_that_drifted_fails_the_drift_check_and_the_step(run: Run, tmp_path: Path) -> None:
    _deployed(run)
    assert run("iac", "check", *post_verify(*DRIFTED)) == ExitCode.ASSERTION_FAILED
    assert _drift_status(tmp_path) == "fail"


def test_without_fail_on_difference_the_step_passes_and_the_record_keeps_the_failure(run: Run, tmp_path: Path) -> None:
    _deployed(run)
    assert run("iac", "check", *post_verify(*DRIFTED, "--no-fail-on-difference")) == ExitCode.OK
    assert _drift_status(tmp_path) == "fail"
    car: CAR = load_record(tmp_path / "out" / "units" / "root").car
    assert car.stages[Stage.POST_VERIFY].verdict.value == "not_met"


def test_a_record_with_its_post_verify_stage_verifies_and_replays(run: Run, tmp_path: Path) -> None:
    _deployed(run)
    run("iac", "check", *post_verify(*DRIFTED))
    unit = tmp_path / "out" / "units" / "root"
    assert (
        verify_record(
            load_record(unit), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )
    report = replay_record(
        unit,
        scratch_dir=tmp_path / "state",
        allow_scratch_in_working_tree=False,
        allow_different_evaluator=False,
        signing_keys_source=signing_keys_source(),
    )
    assert report.problems == () and report.differences == ()
    assert report.replayed >= 2  # at least the binding check and the drift check ran again


def test_a_post_verify_input_about_another_reading_is_a_difference(run: Run, tmp_path: Path) -> None:
    _deployed(run)
    run("iac", "check", *post_verify(*DRIFTED))
    record = load_record(tmp_path / "out" / "units" / "root")
    assert stage_inputs(record) == []
    change = record.car.change
    assert isinstance(change, IacChange) and change.drift_check is not None
    other = change.drift_check.model_copy(update={"resources_read": change.drift_check.resources_read + 1})
    altered = dataclasses.replace(
        record, car=record.car.model_copy(update={"change": change.model_copy(update={"drift_check": other})})
    )
    assert {(difference.stage, difference.field) for difference in stage_inputs(altered)} == {
        ("post_verify", "drift_check")
    }


# A post-verify check of the project's own that fails whatever the readings found.
PROJECT_CHECK = """\
apiVersion: iltero.com/v1
kind: TechnicalAssertion
metadata:
  id: ACME.IAC.DEPLOYMENT.DRIFT.READ_NOTHING
  version: "1.0.0"
  title: The readings read nothing
spec:
  change_type: iac_change
  stage: post_verify
  target:
    kind: deployment
  assert:
    path: drift_check.resources_read
    equal: 0
"""


def test_the_waiver_never_covers_a_failed_check_of_the_project_s_own(run: Run, tmp_path: Path) -> None:
    (Path.cwd() / "assertions" / "ACME.IAC.DEPLOYMENT.DRIFT.READ_NOTHING.yaml").write_text(
        PROJECT_CHECK, encoding="utf-8"
    )
    _deployed(run)
    assert run("iac", "check", *post_verify(*DRIFTED, "--no-fail-on-difference")) == ExitCode.ASSERTION_FAILED


def test_a_resource_gone_by_the_latest_reading_fails_the_drift_check(run: Run, tmp_path: Path) -> None:
    """The first reading found nothing, the latest found the file gone: it went after the first reading."""
    _deployed(run)
    assert run("iac", "check", *post_verify(QUIET[0], DRIFTED[1])) == ExitCode.ASSERTION_FAILED
    assert _drift_status(tmp_path) == "fail"
