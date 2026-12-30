"""``iltero state check``: exit 0 when the state outlives the working directory, 5 when it does not."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from iltero import cli
from iltero.assurance.iac.tools import DEFAULT_IAC_TOOL, IAC_TOOLS
from iltero.core.exit_codes import ExitCode
from tests.conftest import TERRAFORM_FIXTURES

TOOL = IAC_TOOLS[DEFAULT_IAC_TOOL]
BACKENDS = TERRAFORM_FIXTURES / "backend"
Run = Callable[..., tuple[int, str]]


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    monkeypatch.delenv("TF_DATA_DIR", raising=False)

    def _run(*argv: str) -> tuple[int, str]:
        monkeypatch.setattr(sys, "argv", ["iltero", *argv])
        code = cli._run()
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    return _run


def test_a_remote_backend_passes(run: Run) -> None:
    code, output = run("state", "check", "--working-directory", str(BACKENDS / "http"))
    assert code == ExitCode.OK, output
    assert "outside the working directory (the http backend)" in output


@pytest.mark.parametrize("case", ["local", "none"])
def test_state_kept_in_the_working_directory_is_refused(run: Run, case: str) -> None:
    code, output = run("state", "check", "--working-directory", str(BACKENDS / case))
    assert code == ExitCode.INVALID_INPUT, output
    assert "does not keep this unit's state outside the working directory" in output
    assert TOOL.setup_command in output


def test_the_data_directory_comes_from_the_environment(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TF_DATA_DIR", str(BACKENDS / "http" / ".terraform"))
    code, output = run("state", "check", "--working-directory", str(BACKENDS / "none"))
    assert code == ExitCode.OK, output


def test_a_directory_that_does_not_exist_is_a_usage_error(run: Run, tmp_path: Path) -> None:
    code, _ = run("state", "check", "--working-directory", str(tmp_path / "missing"))
    assert code == ExitCode.USAGE_ERROR


def test_a_file_in_place_of_the_directory_is_a_usage_error(run: Run) -> None:
    code, _ = run("state", "check", "--working-directory", str(BACKENDS / "http" / "main.tf"))
    assert code == ExitCode.USAGE_ERROR


def test_the_directory_is_required(run: Run) -> None:
    code, _ = run("state", "check")
    assert code == ExitCode.USAGE_ERROR


def test_no_backend_setting_reaches_the_output(run: Run, tmp_path: Path) -> None:
    marker = "-".join(["backend", "setting", "never", "shown"])
    record = json.loads((BACKENDS / "http" / ".terraform" / "terraform.tfstate").read_text(encoding="utf-8"))
    record["backend"]["config"]["password"] = marker
    (tmp_path / ".terraform").mkdir()
    written = tmp_path / ".terraform" / "terraform.tfstate"
    written.write_text(json.dumps(record), encoding="utf-8")
    code, output = run("state", "check", "--working-directory", str(tmp_path))
    assert code == ExitCode.OK and marker not in output
    record["backend"]["type"] = marker
    written.write_text(json.dumps(record), encoding="utf-8")
    code, output = run("state", "check", "--working-directory", str(tmp_path))
    assert code == ExitCode.INVALID_INPUT and marker not in output
