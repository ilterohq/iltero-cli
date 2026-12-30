"""Every exit goes through the table; the waivable codes are exactly 1 and 3, and only where allowed."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from iltero.assurance.iac.run import plan_stage
from iltero.cli import app
from iltero.core.exit_codes import DOWNGRADEABLE, ExitCode, downgrade
from tests.conftest import git_project

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "iltero"
runner = CliRunner()


_EXIT_NAMES = ("Exit", "exit", "SystemExit")


def test_no_literal_exit_code_outside_the_table() -> None:
    """Exits are called with an ``ExitCode`` member (or the interrupt constant), never a bare number."""
    offenders = []
    for path in PACKAGE.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            is_exit = (isinstance(func, ast.Attribute) and func.attr in _EXIT_NAMES) or (
                isinstance(func, ast.Name) and func.id in _EXIT_NAMES
            )
            if not is_exit:
                continue
            values = [*node.args[:1], *(kw.value for kw in node.keywords if kw.arg == "code")]
            if any(isinstance(v, ast.Constant) and isinstance(v.value, int) for v in values):
                offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}")
    assert offenders == []


@pytest.mark.parametrize("code", [c for c in ExitCode if c >= 4])
def test_four_to_ten_survive_every_waiver(code: ExitCode) -> None:
    assert downgrade(code, DOWNGRADEABLE) is code


def test_indeterminate_survives_where_only_failed_is_waived() -> None:
    assert downgrade(ExitCode.INDETERMINATE, frozenset({ExitCode.ASSERTION_FAILED})) is ExitCode.INDETERMINATE


def test_usage_errors_exit_two() -> None:
    assert runner.invoke(app, ["--no-such-option"]).exit_code == ExitCode.USAGE_ERROR


def test_doctor_exits_only_ready_not_ready_or_integrity() -> None:
    assert runner.invoke(app, ["doctor", "--format", "json"]).exit_code in (
        ExitCode.OK,
        ExitCode.EVALUATOR_ERROR,
        ExitCode.INTEGRITY_FAILED,
    )


def test_the_plan_stage_records_the_code_before_any_waiver(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """``run.json`` carries the computed code and the mode; ``--advisory`` changes only what the process exits with."""
    project = git_project(tmp_path / "project", "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC")
    monkeypatch.chdir(project)
    monkeypatch.setattr(plan_stage, "resolve_opa", lambda override: None)
    plan = ROOT / "tests" / "fixtures" / "iac" / "terraform" / "plan-create.json"
    argv = ["--scratch-dir", str(tmp_path / "state"), "iac", "check", "--stage", "plan", "--plan", str(plan)]
    result = runner.invoke(app, [*argv, "--out", str(tmp_path / "out"), "--advisory"])
    assert result.exit_code == ExitCode.COVERAGE_GAP
    run = json.loads((tmp_path / "out" / "run.json").read_bytes())
    assert run["units"]["root"]["stages"]["plan"] == {"exit_code": 6, "enforcement_mode": "advisory"}
    summary = json.loads((tmp_path / "out" / "units" / "root" / "plan" / "summary.json").read_bytes())
    assert summary["verdict"]["value"] == "incomplete" and summary["exit_code"] == 6
