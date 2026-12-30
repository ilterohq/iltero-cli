"""``iltero iac check --local`` in a project linked to a server: a plan checked on a developer's machine.

A local check makes no request, writes a record the server did not open, and says so. In CI it runs only in a job a
pull request started, as a preview. It is refused with an upload, and at every stage after the plan. Without
``--local``, a linked project outside CI is refused.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from iltero.assurance.car.attribution import NO_CI_JOB, ci_job
from iltero.assurance.run.local_check import LOCAL_CHECK, PULL_REQUEST_PREVIEW
from iltero.core.exit_codes import ExitCode
from tests.conftest import github_event
from tests.unit.commands.iac.test_iac_check_post_verify import QUIET, post_verify
from tests.unit.commands.iac.test_iac_check_tracked import PLAN, POST_DEPLOY, Tracked


@pytest.fixture
def tracked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Tracked:
    return Tracked(tmp_path, monkeypatch, capsys)


def test_a_local_check_with_an_upload_is_refused(tracked: Tracked) -> None:
    code, output = tracked.local("--upload")
    assert code == ExitCode.USAGE_ERROR and "A --local check has no such run" in output
    assert tracked.server.requests == []


def test_the_ci_job_line_of_a_local_record_names_no_job(tracked: Tracked) -> None:
    code, output = tracked.local()
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    assert ci_job(tracked.record()) == NO_CI_JOB


def test_outside_a_ci_job_a_linked_project_is_refused_and_told_about_local(tracked: Tracked) -> None:
    tracked.monkeypatch.setenv("GITHUB_ACTIONS", "")
    code, output = tracked.tracked()
    assert code == ExitCode.USAGE_ERROR and "add --local" in output
    assert tracked.server.requests == []
    assert not (tracked.tmp_path / "out").exists()


def test_a_local_plan_check_sends_nothing_and_writes_a_record_the_server_did_not_open(tracked: Tracked) -> None:
    code, output = tracked.local()
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    assert tracked.server.requests == []
    assert tracked.record().run.opened_by == "local"
    assert " ".join(LOCAL_CHECK.split()) in " ".join(output.split())


def test_a_local_check_in_a_linked_project_is_not_warned_that_a_link_is_missing(tracked: Tracked) -> None:
    tracked.monkeypatch.setenv("ILTERO_API_URL", "https://iltero.example.com/v1")
    _, output = tracked.local()
    assert "ILTERO_API_URL names a server" not in " ".join(output.split())


def test_local_in_a_ci_job_a_pull_request_did_not_start_is_refused(tracked: Tracked) -> None:
    tracked.monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    code, output = tracked.run("--local")
    assert code == ExitCode.USAGE_ERROR and "A pull request did not start this job" in " ".join(output.split())
    assert tracked.server.requests == []


def test_a_deployment_that_names_a_pull_request_is_not_a_preview(tracked: Tracked) -> None:
    """Only the event that started the job counts: a run after a merge may name the pull request it merged."""
    tracked.monkeypatch.setenv("GITHUB_EVENT_NAME", "workflow_run")
    github_event(tracked.tmp_path, tracked.monkeypatch, {"workflow_run": {"pull_requests": [{"number": 7}]}})
    code, output = tracked.run("--local")
    assert code == ExitCode.USAGE_ERROR and "A pull request did not start this job" in " ".join(output.split())
    assert tracked.server.requests == []


def test_local_under_a_ci_system_the_cli_cannot_name_is_refused(tracked: Tracked) -> None:
    tracked.monkeypatch.delenv("GITHUB_ACTIONS")
    tracked.monkeypatch.setenv("CI", "true")
    code, output = tracked.run("--local")
    assert code == ExitCode.USAGE_ERROR and "cannot name this CI system" in " ".join(output.split())
    assert tracked.server.requests == []


def _pull_request_job(tracked: Tracked, event: str) -> None:
    tracked.monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    github_event(tracked.tmp_path, tracked.monkeypatch, {"pull_request": {"number": 7}})


@pytest.mark.parametrize("event", ["pull_request", "pull_request_target"])
def test_a_ci_job_a_pull_request_started_previews_the_plan_locally(tracked: Tracked, event: str) -> None:
    _pull_request_job(tracked, event)
    code, output = tracked.run("--local")
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    assert tracked.server.requests == []
    record = tracked.record()
    assert record.run.opened_by == "local" and ci_job(record) == NO_CI_JOB
    assert " ".join(PULL_REQUEST_PREVIEW.split()) in " ".join(output.split())


@pytest.mark.parametrize(
    ("argv", "stage", "said"),
    [
        (("--upload",), ("--stage", "plan", "--plan", str(PLAN)), "A --local check has no such run"),
        ((), ("--stage", "pre_deploy", "--plan", str(PLAN)), "pre-deploy stage reads the server's reply"),
        ((), POST_DEPLOY, "--local checks a plan only"),
        ((), post_verify(*QUIET), "--local checks a plan only"),
    ],
    ids=["upload", "pre_deploy", "post_deploy", "post_verify"],
)
def test_a_pull_request_preview_is_still_plan_only_and_never_uploaded(
    tracked: Tracked, argv: tuple[str, ...], stage: tuple[str, ...], said: str
) -> None:
    _pull_request_job(tracked, "pull_request")
    code, output = tracked.run("--local", *argv, stage=stage)
    assert code == ExitCode.USAGE_ERROR and said in " ".join(output.split()), output
    assert tracked.server.requests == []


@pytest.mark.parametrize(
    ("stage", "said"),
    [
        (("--stage", "pre_deploy", "--plan", str(PLAN)), "pre-deploy stage reads the server's reply"),
        (POST_DEPLOY, "--local checks a plan only"),
        (post_verify(*QUIET), "--local checks a plan only"),
    ],
    ids=["pre_deploy", "post_deploy", "post_verify"],
)
def test_a_local_check_after_the_plan_is_refused(tracked: Tracked, stage: tuple[str, ...], said: str) -> None:
    code, output = tracked.local(stage=stage)
    assert code == ExitCode.USAGE_ERROR and said in " ".join(output.split()), output
    assert tracked.server.requests == []
