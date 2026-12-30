"""``iltero image check`` in a tracked run: a stage that starts a record refuses a job with no repository.

A record of a run the server opened names the repository its code comes from. Here the CI job names none, and the
checkout has no origin remote, so the build and the deployment's pre-deploy stage stop before they evaluate anything.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from iltero.core.exit_codes import ExitCode
from tests.unit.commands.image.test_image_check_tracked import Build
from tests.unit.commands.image.test_image_deploy_tracked import Deployment


def _without_origin(project: Path) -> None:
    subprocess.run(["git", "remote", "remove", "origin"], cwd=project, check=True)


def test_a_build_job_with_no_repository_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    build = Build(tmp_path, monkeypatch, capsys)
    _without_origin(build.project)
    code, output = build.check()
    assert code == ExitCode.SOURCE_NOT_IDENTIFIED and "names no repository for this job" in output
    assert not (tmp_path / "out").exists()


def test_a_deployment_job_with_no_repository_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    deployment = Deployment(tmp_path, monkeypatch, capsys)
    _without_origin(deployment.project)
    code, output = deployment.pre_deploy()
    assert code == ExitCode.SOURCE_NOT_IDENTIFIED and "names no repository for this job" in output
    # The stage locks the unit's folder before it reads the source, so the folder exists, but it holds no record.
    assert not list((tmp_path / "out").rglob("car.json"))
