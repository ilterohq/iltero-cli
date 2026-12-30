"""A run that expects its pre-deploy approval stage needs it: ``iltero iac check`` in a run the server opened.

A post-deploy stage still records an apply that happened without that stage, and exits with an integrity failure,
whether or not the environment is production. A run whose environment's policy leaves the stage out, and a local
run, do not need it. A project file edited after the plan stage to leave the approval out is
refused, and nothing is written or sent.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.assertion import Stage

from iltero.core.exit_codes import ExitCode
from tests.unit.commands.iac.test_iac_check_tracked import (
    APPLY,
    APPROVAL_LEFT_OUT_BY_POLICY,
    NOT_PRODUCTION,
    POST_DEPLOY,
    Tracked,
    _head,
    _planned,
    _terms,
)

APPROVAL_LEFT_OUT = "stages: {out_of_scope: [pre_deploy]}"


@pytest.fixture
def tracked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Tracked:
    return Tracked(tmp_path, monkeypatch, capsys)


def _leave_out_the_approval(project: Path) -> None:
    config = project / ".iltero" / "config.yml"
    config.write_text(config.read_text(encoding="utf-8").replace("stages: {out_of_scope: []}", APPROVAL_LEFT_OUT))


PRODUCTION: dict[str, Any] = {
    "policy": {"digest": "sha256:" + "5" * 64, "enforcement_mode": "enforcing", "is_production": True}
}
PRE_DEPLOY = ("--stage", "pre_deploy", "--plan", str(APPLY / "create.plan.json"))
# What the CLI says when the record lacks the pre-deploy approval stage the run expects.
MISSING = "has no pre-deploy approval stage, which this run expects"


def _files(out: Path) -> dict[str, bytes]:
    return {str(path.relative_to(out)): path.read_bytes() for path in sorted(out.rglob("*")) if path.is_file()}


# What the CLI says of a project file that leaves out the approval stage: only post_verify can be left out.
ONLY_THE_READING = "only post_verify can be left out by the project"


@pytest.mark.parametrize(
    ("stage", "argv", "exits", "says"),
    [
        ("pre_deploy", PRE_DEPLOY, ExitCode.USAGE_ERROR, ONLY_THE_READING),
        ("post_deploy", POST_DEPLOY, ExitCode.USAGE_ERROR, ONLY_THE_READING),
    ],
    ids=["pre_deploy", "post_deploy"],
)
def test_a_later_stage_given_a_project_file_that_leaves_out_the_approval_writes_and_sends_nothing(
    tracked: Tracked, stage: str, argv: tuple[str, ...], exits: ExitCode, says: str
) -> None:
    """The scope was fixed at the plan stage. The stage refuses the project, and writes and sends nothing."""
    _planned(tracked, **PRODUCTION)
    tracked.serve_terms(_terms(_head(tracked.project), stage=stage, **PRODUCTION))
    _leave_out_the_approval(tracked.project)
    before = _files(tracked.tmp_path / "out")
    server = tracked.accept_uploads()
    code, output = tracked.tracked("--upload", stage=argv)
    assert code == exits and says in output, output
    assert _files(tracked.tmp_path / "out") == before
    assert server.requests == []


def test_a_production_post_deploy_without_the_approval_stage_is_recorded_and_exits_9(tracked: Tracked) -> None:
    _planned(tracked, **PRODUCTION)
    code, output = tracked.tracked(stage=POST_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED and MISSING in output
    # The apply happened, so the record keeps what was applied.
    assert set(tracked.record().stages) == {Stage.PLAN, Stage.POST_DEPLOY}
    summary = _summary(tracked)
    # The summary gives the code the process exits with, and names the problem.
    assert summary["exit_code"] == ExitCode.INTEGRITY_FAILED and MISSING in summary["problem"]


def test_the_record_of_a_production_apply_without_approval_is_still_uploaded(tracked: Tracked) -> None:
    _planned(tracked, **PRODUCTION)
    server = tracked.accept_uploads()
    code, output = tracked.tracked("--upload", stage=POST_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED, output
    assert "/v1/assurance/records" in [request.url.path for request in server.requests]


def test_a_production_run_with_its_approval_stage_reports_no_problem(tracked: Tracked) -> None:
    _planned(tracked, **PRODUCTION)
    tracked.serve_terms(_terms(_head(tracked.project), stage="pre_deploy", **PRODUCTION))
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    tracked.serve_terms(_terms(_head(tracked.project), stage="post_deploy", **PRODUCTION))
    code, output = tracked.tracked(stage=POST_DEPLOY)
    assert code != ExitCode.INTEGRITY_FAILED and "approval stage" not in output, output
    assert _summary(tracked)["problem"] is None


def test_a_local_run_reports_no_problem_without_the_approval_stage(tracked: Tracked) -> None:
    """Nothing says whether such a run is for production, so a missing approval stage stops nothing.

    Only a project that is not linked to a server runs a deployment's stages on its own.
    """
    tracked.unlink()
    plan = ("--stage", "plan", "--plan", POST_DEPLOY[POST_DEPLOY.index("--plan") + 1])
    code, output = tracked.run("--environment", "production", stage=plan)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    code, output = tracked.run(stage=POST_DEPLOY)
    assert code != ExitCode.INTEGRITY_FAILED and "approval stage" not in output, output


def _summary(tracked: Tracked) -> dict[str, Any]:
    path = tracked.tmp_path / "out" / "units" / "root" / "post_deploy" / "summary.json"
    summary: dict[str, Any] = json.loads(path.read_bytes())
    return summary


def test_a_non_production_post_deploy_without_the_approval_stage_is_recorded_and_exits_9(tracked: Tracked) -> None:
    _planned(tracked, **NOT_PRODUCTION)
    code, output = tracked.tracked(stage=POST_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED and MISSING in output, output
    # The stage is recorded first: the record holds what was applied.
    assert set(tracked.record().stages) == {Stage.PLAN, Stage.POST_DEPLOY}
    summary = _summary(tracked)
    assert summary["exit_code"] == ExitCode.INTEGRITY_FAILED and MISSING in summary["problem"]
    assert "production" not in summary["problem"]


def test_a_run_whose_policy_leaves_the_approval_stage_out_reports_no_problem(tracked: Tracked) -> None:
    _planned(tracked, **APPROVAL_LEFT_OUT_BY_POLICY)
    code, output = tracked.tracked(stage=POST_DEPLOY)
    assert code != ExitCode.INTEGRITY_FAILED and "approval stage" not in output, output
    assert _summary(tracked)["problem"] is None


def test_a_record_edited_to_leave_the_approval_stage_out_is_refused_before_the_stage_is_written(
    tracked: Tracked,
) -> None:
    """The run expects the approval stage. A record under --out edited to say it doesn't is refused, and post-deploy
    writes no stage."""
    _planned(tracked, **NOT_PRODUCTION)
    out = tracked.tmp_path / "out"
    # Both files keep the run's scope at their top level. Each is edited the way the environment's policy would have
    # written it: pre_deploy moves from the expected stages to the stages out of scope.
    for path in (out / "run.json", out / "units" / "root" / "car.json"):
        document = json.loads(path.read_bytes())
        document["expected_stages"] = [stage for stage in document["expected_stages"] if stage != "pre_deploy"]
        document["out_of_scope"] = [{"stage": "pre_deploy", "reason": "environment_policy", "declared_in": None}]
        path.write_bytes(canonical_bytes(document) if path.name == "car.json" else json.dumps(document).encode())
    code, output = tracked.tracked(stage=POST_DEPLOY)
    # The scope check refuses it: the run's stages are the server's, not the ones the edited files name.
    assert code == ExitCode.INVALID_INPUT and "This run started with stages plan, post_deploy, post_verify" in output
    assert not (out / "units" / "root" / "post_deploy").exists()
