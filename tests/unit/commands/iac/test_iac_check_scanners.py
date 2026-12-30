"""``iac check`` given scanner reports: the plan stage keeps them, and every other run or stage refuses them."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

from iltero import cli
from iltero.assurance.iac.run import plan_stage
from iltero.core.exit_codes import ExitCode
from tests.conftest import FIXTURES
from tests.unit.commands.iac.test_iac_check import Assure, assure, project
from tests.unit.commands.iac.test_iac_check_tracked import Tracked, tracked

__all__ = ["assure", "tracked", "project"]
CHECKOV = FIXTURES / "iac" / "scanners" / "checkov-terraform-plan.json"


def test_the_plan_stage_keeps_a_report_but_iltero_s_mapping_never_decides_the_project_s_own_copies(
    project: Path, tmp_path: Path, assure: Assure
) -> None:
    """The project's assertions are its own copies of the starters. Only a scanner check mapping of the project's own
    decides them, and the project gave none."""
    code, _ = assure("--scanner", "checkov", "--scanner-report", str(CHECKOV))
    assert code == ExitCode.COVERAGE_GAP
    car = json.loads((tmp_path / "out" / "units" / "root" / "car.json").read_bytes())
    scanners = car["stages"]["plan"]["scanners"]
    assert [report["tool"] for report in scanners["reports"]] == ["checkov"]
    assert [applied["origin"] for applied in scanners["scanner_check_mappings"]] == ["shipped"]
    assert all(event["provenance"]["scanner_checks"] is None for event in car["events"])


def test_the_record_says_which_groups_came_from_the_project_file_and_which_from_the_command_line(
    project: Path, tmp_path: Path, assure: Assure, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The record names the project file by the digest of its bytes. No mapping of the project's own lets these
    scanners decide its assertions, so the test skips the check that would stop the stage for that."""
    config = project / ".iltero" / "config.yml"
    text = config.read_text(encoding="utf-8")
    assert "iac_scanner_requirements: []" in text
    required = "iac_scanner_requirements: [{any_of: [checkov]}]"
    config.write_text(text.replace("iac_scanner_requirements: []", required), encoding="utf-8")
    monkeypatch.setattr(plan_stage, "check_requirements_can_be_met", lambda *args, **kwargs: None)
    assure("--require-scanner", "trivy")
    car = json.loads((tmp_path / "out" / "units" / "root" / "car.json").read_bytes())
    scanners = car["stages"]["plan"]["scanners"]
    assert [(group["any_of"], group["source"]) for group in scanners["scanner_requirements"]] == [
        (["checkov"], "project_file"),
        (["trivy"], "command_line"),
    ]
    assert scanners["scanner_requirements_declared_in"] == {
        "path": ".iltero/config.yml",
        "digest": "sha256:" + hashlib.sha256(config.read_bytes()).hexdigest(),
    }


def test_a_scanner_this_cli_cannot_read_is_a_usage_error_and_nothing_is_written(
    project: Path, tmp_path: Path, assure: Assure
) -> None:
    code, output = assure("--scanner", "tfsec", "--scanner-report", str(CHECKOV))
    assert code == ExitCode.USAGE_ERROR and "The plan stage reads reports of checkov and trivy." in output
    assert not (tmp_path / "out").exists()


def test_a_report_without_its_scanner_is_a_usage_error(project: Path, tmp_path: Path, assure: Assure) -> None:
    code, _ = assure("--scanner-report", str(CHECKOV))
    assert code == ExitCode.USAGE_ERROR


def test_a_run_the_server_opened_refuses_the_scanner_options_before_anything_is_sent(tracked: Tracked) -> None:
    for option in (
        ("--scanner", "checkov", "--scanner-report", str(CHECKOV)),
        ("--scanner-check-mapping", str(CHECKOV)),
        ("--require-scanner", "trivy"),
        ("--local-exceptions", str(CHECKOV)),
    ):
        code, output = tracked.tracked(*option)
        assert code == ExitCode.USAGE_ERROR and "A run the server opened does not accept" in output
        assert tracked.server.requests == []


def test_a_stage_after_the_plan_refuses_the_scanner_options(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Only the plan stage reads scanner reports."""
    for option, named in (
        (("--scanner", "checkov", "--scanner-report", str(CHECKOV)), "--scanner/--scanner-report"),
        (("--scanner-check-mapping", str(CHECKOV)), "--scanner-check-mapping"),
        (("--require-scanner", "trivy"), "--require-scanner"),
        (("--local-exceptions", str(CHECKOV)), "--local-exceptions"),
    ):
        argv = ["--scratch-dir", str(tmp_path / "state"), "iac", "check", "--stage", "post_deploy"]
        monkeypatch.setattr(sys, "argv", ["iltero", *argv, "--out", str(tmp_path / "out"), *option])
        assert cli._run() == ExitCode.USAGE_ERROR
        captured = capsys.readouterr()
        assert f"The post-deploy stage does not accept {named}" in captured.out + captured.err


def test_a_broken_project_scanner_check_mapping_is_refused_even_without_a_report_and_nothing_is_written(
    project: Path, tmp_path: Path, assure: Assure
) -> None:
    """The set is read and checked before anything is written, so a broken one is never silently ignored."""
    broken = project / "scanner-check-mapping.json"
    broken.write_text("{not json", encoding="utf-8")
    code, output = assure("--scanner-check-mapping", str(broken))
    assert code == ExitCode.INVALID_INPUT and "This is not a scanner check mapping the CLI can apply" in output
    assert not (tmp_path / "out" / "units").exists()


def _name_a_broken_mapping(root: Path) -> None:
    """Have the project's configuration name a scanner check mapping file that is not one."""
    (root / "broken-scanner-check-mapping.json").write_text("{not json", encoding="utf-8")
    config = root / ".iltero" / "config.yml"
    text = config.read_text(encoding="utf-8").replace(
        "scanner_check_mapping: null", "scanner_check_mapping: broken-scanner-check-mapping.json"
    )
    config.write_text(text, encoding="utf-8")


def test_a_broken_scanner_check_mapping_the_configuration_names_is_refused(
    project: Path, tmp_path: Path, assure: Assure
) -> None:
    _name_a_broken_mapping(project)
    code, output = assure()
    assert code == ExitCode.INVALID_INPUT and "This is not a scanner check mapping the CLI can apply" in output


def test_a_run_the_server_opened_never_reads_the_project_s_scanner_check_mapping(tracked: Tracked) -> None:
    """The server's rules decide such a run, so a project's scanner check mapping is never applied there, nor read."""
    _name_a_broken_mapping(tracked.project)
    code, output = tracked.tracked()
    assert code in (ExitCode.OK, ExitCode.ASSERTION_FAILED, ExitCode.INDETERMINATE, ExitCode.COVERAGE_GAP), output
    assert "This is not a scanner check mapping the CLI can apply" not in output


def test_requiring_a_scanner_this_cli_cannot_read_is_a_usage_error(
    project: Path, tmp_path: Path, assure: Assure
) -> None:
    code, output = assure("--require-scanner", "tfsec")
    assert (
        code == ExitCode.USAGE_ERROR
        and "--require-scanner tfsec: The plan stage reads reports of checkov and trivy." in output
    )
    assert not (tmp_path / "out").exists()


def test_a_broken_exceptions_file_is_refused_even_without_a_report_and_nothing_is_written(
    project: Path, tmp_path: Path, assure: Assure
) -> None:
    broken = project / "exceptions.json"
    broken.write_text("{not json", encoding="utf-8")
    code, output = assure("--local-exceptions", str(broken))
    assert code == ExitCode.INVALID_INPUT and "This is not an exceptions file the CLI can apply" in output
    assert not (tmp_path / "out" / "units").exists()


def test_an_exceptions_file_outside_the_project_is_refused_and_nothing_is_written(
    project: Path, tmp_path: Path, assure: Assure
) -> None:
    """The record names the file by its path in the project, so a file elsewhere cannot be named."""
    outside = tmp_path / "exceptions.json"
    outside.write_text("{}", encoding="utf-8")
    code, output = assure("--local-exceptions", str(outside))
    assert code == ExitCode.INVALID_INPUT and "outside the project folder" in " ".join(output.split())
    assert not (tmp_path / "out" / "units").exists()


def test_a_run_the_server_opened_never_reads_the_project_s_scanner_requirements_or_exceptions(
    tracked: Tracked,
) -> None:
    """The server's rules decide such a run, so the project's required scanners and exceptions file are not read."""
    config = tracked.project / ".iltero" / "config.yml"
    text = config.read_text(encoding="utf-8")
    text = text.replace("iac_scanner_requirements: []", "iac_scanner_requirements: [{any_of: [checkov]}]")
    config.write_text(
        text.replace("local_exceptions: null", "local_exceptions: missing-exceptions.yaml"), encoding="utf-8"
    )
    code, output = tracked.tracked()
    assert code in (ExitCode.OK, ExitCode.ASSERTION_FAILED, ExitCode.INDETERMINATE, ExitCode.COVERAGE_GAP), output
    scanners = tracked.record().stages[next(iter(tracked.record().stages))].scanners
    assert scanners is None


def test_a_report_taken_of_another_plan_is_refused(project: Path, tmp_path: Path, assure: Assure) -> None:
    """Not one of its results is about a resource of this plan, so keeping it would look like evidence about it."""
    other = FIXTURES / "iac" / "terraform" / "plan-move.json"
    code, output = assure("--plan", str(other), "--scanner", "checkov", "--scanner-report", str(CHECKOV))
    assert code == ExitCode.INVALID_INPUT and "None of the" in output and "is about a resource of the plan" in output
