"""``iltero image check`` at the three stages of an image deployment, with the real pinned evaluator.

The workload is a real Deployment whose rollout finished, read from a cluster
after the deployment. The record verifies and replays.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from iltero import cli
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.session import replay_record
from iltero.assurance.car.verified import verify_record
from iltero.core.exit_codes import ExitCode
from tests.conftest import git_project
from tests.signing_keys_helper import signing_keys_source
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.unit.commands.image.test_image_deploy import IMAGE, reading

pytestmark = requires_opa
Run = Callable[..., int]


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    project = git_project(tmp_path / "project", "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED")
    monkeypatch.chdir(project)
    if OVERRIDE:  # the root fixtures clear it; the command reads it as a setting
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)

    def _run(stage: str, *extra: str) -> int:
        argv = ["--scratch-dir", str(tmp_path / "state"), "image", "check", "--stage", stage]
        monkeypatch.setattr(sys, "argv", ["iltero", *argv, "--out", str(tmp_path / "out"), *extra])
        code = cli._run()
        capsys.readouterr()
        return code

    return _run


@pytest.fixture
def record(run: Run, tmp_path: Path) -> Record:
    """The record of the three stages of a deployment whose rollout finished."""
    # The approval check is not decided in a local run.
    assert run("pre_deploy", "--image", IMAGE) == ExitCode.INDETERMINATE
    assert run("post_deploy", "--image", IMAGE) == ExitCode.OK
    assert run("post_verify", *reading("deployment-rolled-out")) == ExitCode.OK
    return load_record(tmp_path / "out" / "units" / "root")


def test_the_record_of_a_deployment_verifies_and_replays(record: Record, tmp_path: Path) -> None:
    assert (
        verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )
    report = replay_record(
        tmp_path / "out" / "units" / "root",
        scratch_dir=tmp_path / "state",
        allow_scratch_in_working_tree=False,
        allow_different_evaluator=False,
        signing_keys_source=signing_keys_source(),
    )
    assert report.problems == () and report.differences == ()
    # The approval check and the two checks that the environment accepted the image (by its build, or as an external
    # image) at pre-deploy, then one check at each later stage.
    assert report.replayed == 5


def test_the_accepted_build_check_is_unknown_in_a_run_the_cli_opened(record: Record) -> None:
    (event,) = [
        event for event in record.car.events if event.assertion.id == "ILT.IMAGE.CHANGE.BUILD.BUILT_IN_A_TRACKED_RUN"
    ]
    assert (event.evaluation.status, event.evaluation.status_reason) == ("unknown", "not_supplied_by_the_server")
