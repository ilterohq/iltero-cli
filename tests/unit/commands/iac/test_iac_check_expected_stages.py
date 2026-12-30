"""``iltero iac check`` in a run the server opened: the server's list of expected stages decides the record's scope.

The server is the same fake as in ``test_iac_check_tracked.py``. Its run settings expect the reading back after the
deployment (post-verify) unless a test says otherwise.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.common.assertion import Stage

from iltero.core.exit_codes import ExitCode
from tests.unit.commands.iac.test_iac_check_tracked import NOT_PRODUCTION, Tracked, _head, _terms

WITHOUT_POST_VERIFY: dict[str, Any] = {**NOT_PRODUCTION, "expected_stages": ["plan", "pre_deploy", "post_deploy"]}
# Run settings whose environment's policy needs no approval step before the apply.
WITHOUT_APPROVAL: dict[str, Any] = {**NOT_PRODUCTION, "expected_stages": ["plan", "post_deploy", "post_verify"]}


@pytest.fixture
def tracked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Tracked:
    return Tracked(tmp_path, monkeypatch, capsys)


def _leave_out(project: Path, stages: str) -> None:
    config = project / ".iltero" / "config.yml"
    text = config.read_text(encoding="utf-8").replace("out_of_scope: []", f"out_of_scope: [{stages}]")
    config.write_text(text, encoding="utf-8")


def _left_out(tracked: Tracked) -> list[tuple[str, str]]:
    return [(item.stage.value, item.reason) for item in tracked.record().out_of_scope]


def test_a_stage_the_server_does_not_expect_is_left_out_by_the_environment_policy(tracked: Tracked) -> None:
    tracked.serve_terms(_terms(_head(tracked.project), **WITHOUT_POST_VERIFY))
    code, output = tracked.tracked()
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    assert tracked.record().expected_stages == [Stage.PLAN, Stage.PRE_DEPLOY, Stage.POST_DEPLOY]
    assert _left_out(tracked) == [("post_verify", "environment_policy")]


def test_the_server_decides_even_when_the_project_also_leaves_the_stage_out(tracked: Tracked) -> None:
    _leave_out(tracked.project, "post_verify")
    tracked.serve_terms(_terms(_head(tracked.project), **WITHOUT_POST_VERIFY))
    code, output = tracked.tracked()
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    assert _left_out(tracked) == [("post_verify", "environment_policy")]


def test_a_project_that_leaves_out_a_stage_the_server_expects_is_refused_and_nothing_is_written(
    tracked: Tracked,
) -> None:
    _leave_out(tracked.project, "post_verify")
    tracked.serve_terms(_terms(_head(tracked.project), **NOT_PRODUCTION))
    code, output = tracked.tracked()
    assert code == ExitCode.USAGE_ERROR and "The server expects the post-verify stage" in output
    assert not (tracked.tmp_path / "out").exists()


def test_the_environment_policy_may_leave_out_the_approval_stage(tracked: Tracked) -> None:
    tracked.serve_terms(_terms(_head(tracked.project), **WITHOUT_APPROVAL))
    code, output = tracked.tracked()
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    assert tracked.record().expected_stages == [Stage.PLAN, Stage.POST_DEPLOY, Stage.POST_VERIFY]
    assert _left_out(tracked) == [("pre_deploy", "environment_policy")]


def test_a_project_that_leaves_out_the_approval_stage_is_refused_and_nothing_is_written(tracked: Tracked) -> None:
    """Only the environment's policy, which the server holds, can leave out the pre-deploy stage."""
    _leave_out(tracked.project, "pre_deploy")
    tracked.serve_terms(_terms(_head(tracked.project), **NOT_PRODUCTION))
    code, output = tracked.tracked()
    assert code == ExitCode.USAGE_ERROR and "only post_verify can be left out by the project" in output
    assert not (tracked.tmp_path / "out").exists()
