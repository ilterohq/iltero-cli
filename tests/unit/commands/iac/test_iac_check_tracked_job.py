"""``iltero iac check`` in a tracked run: how the stage holds the server's answer to the CI job it runs in.

The server names the job it verified for the run token. The stage refuses an answer for another job, and warns
when it could not compare the job itself. The server is the fake in ``test_iac_check_tracked.py``.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from iltero.assurance.car.attribution import ci_job
from iltero.core.exit_codes import ExitCode
from tests.unit.cloud.conftest import JOB_ID, RUN_ID, identity_token_with, runner_issues
from tests.unit.commands.iac.test_iac_check_tracked import _TOKENS, Tracked


@pytest.fixture
def tracked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Tracked:
    return Tracked(tmp_path, monkeypatch, capsys)


@pytest.mark.parametrize(
    ("claims", "warned"), [({"check_run_id": int(JOB_ID)}, False), ({}, True)], ids=["named", "unnamed"]
)
def test_a_job_the_cli_could_not_compare_itself_is_warned_about(
    tracked: Tracked, claims: dict[str, Any], warned: bool
) -> None:
    runner_issues(tracked.monkeypatch, claims)
    code, output = tracked.tracked()
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    assert ("only the pipeline run and attempt were checked" in output) is warned


def test_the_ci_job_line_points_to_the_server(tracked: Tracked) -> None:
    code, output = tracked.tracked()
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    line = ci_job(tracked.record())
    assert line.startswith("NOT IN THE RECORD") and RUN_ID in line


def test_a_stage_whose_token_names_no_job_still_runs(tracked: Tracked) -> None:
    tracked.terms["ci_identity"]["ci_job_id"] = None
    code, output = tracked.tracked()
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output


def test_a_token_issued_to_another_job_writes_nothing(tracked: Tracked) -> None:
    runner_issues(tracked.monkeypatch, {"check_run_id": 7})
    code, output = tracked.tracked()
    assert code == ExitCode.SOURCE_NOT_IDENTIFIED and "answered for job" in output
    assert not (tracked.tmp_path / "out").exists()


@pytest.mark.parametrize(("variable", "value"), [("GITHUB_RUN_ATTEMPT", "2"), ("GITHUB_RUN_ID", "1234567")])
def test_a_run_token_issued_to_another_job_is_refused(tracked: Tracked, variable: str, value: str) -> None:
    tracked.monkeypatch.setenv(variable, value)
    code, output = tracked.tracked()
    assert code == ExitCode.SOURCE_NOT_IDENTIFIED and "not for this job" in output
    assert [request.url.path for request in tracked.server.requests] == [_TOKENS]


def test_a_token_from_the_variable_names_no_job_the_cli_vouches_for(tracked: Tracked) -> None:
    tracked.monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_URL")
    tracked.monkeypatch.setenv("ILTERO_ID_TOKEN", identity_token_with({"check_run_id": int(JOB_ID)}))
    code, output = tracked.tracked()
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    assert "only the pipeline run and attempt were checked" in output


def test_a_token_in_the_variable_is_refused_when_the_job_can_ask_its_ci_system(tracked: Tracked) -> None:
    tracked.monkeypatch.setenv("ILTERO_ID_TOKEN", identity_token_with({"check_run_id": int(JOB_ID)}))
    code, output = tracked.tracked()
    assert code == ExitCode.USAGE_ERROR and "Unset ILTERO_ID_TOKEN" in output
    assert tracked.server.requests == []


def test_a_tracked_run_needs_an_identity_token(tracked: Tracked) -> None:
    tracked.monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_URL")
    code, output = tracked.tracked()
    assert code == ExitCode.USAGE_ERROR and "id-token: write" in output
    assert tracked.server.requests == []


def test_a_job_with_no_repository_writes_nothing(tracked: Tracked) -> None:
    """A record of a run the server opened names the repository its code comes from. The CI job names none here, and
    the checkout has no origin remote, so the stage stops before it evaluates anything."""
    subprocess.run(["git", "remote", "remove", "origin"], cwd=tracked.project, check=True)
    code, output = tracked.tracked()
    assert code == ExitCode.SOURCE_NOT_IDENTIFIED and "names no repository for this job" in output
    assert not (tracked.tmp_path / "out").exists()
    # The stage asked for its run token, which says the run is one the server opened, and downloaded the run's bundle.
    # It sent no result, record or file.
    sent = [request.url.path for request in tracked.server.requests if request.method == "POST"]
    assert sent == [_TOKENS]
