"""``iltero units list``: the project's units in deploy order, as a table or as JSON on stdout."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from iltero import cli
from iltero.cli import app
from tests.conftest import PROJECT_CONFIG

runner = CliRunner()


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "repo"
    (root / ".iltero").mkdir(parents=True)
    (root / ".iltero" / "config.yml").write_text(PROJECT_CONFIG, encoding="utf-8")
    monkeypatch.chdir(root)
    return root


def _write_units(root: Path, *units: dict[str, object]) -> None:
    (root / ".iltero" / "units.json").write_text(json.dumps({"version": 1, "units": list(units)}), encoding="utf-8")
    for unit in units:
        (root / str(unit["working_directory"])).mkdir(parents=True)


def test_json_lists_the_units_in_deploy_order_and_nothing_else(repo: Path) -> None:
    _write_units(
        repo,
        {"name": "compute", "depends_on": ["network"], "working_directory": "units/compute"},
        {"name": "network", "depends_on": [], "working_directory": "units/network"},
    )
    result = runner.invoke(app, ["units", "list", "--format", "json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == [
        {"name": "network", "depends_on": [], "working_directory": "units/network"},
        {"name": "compute", "depends_on": ["network"], "working_directory": "units/compute"},
    ]


def test_without_a_units_file_the_one_unit_is_root(repo: Path) -> None:
    result = runner.invoke(app, ["units", "list", "--format", "json"])
    assert (result.exit_code, json.loads(result.stdout)) == (
        0,
        [{"name": "root", "depends_on": [], "working_directory": "."}],
    )


def test_text_shows_each_unit_with_its_directory_and_dependencies(repo: Path) -> None:
    _write_units(
        repo,
        {"name": "network", "depends_on": [], "working_directory": "units/[bold]net"},
        {"name": "compute", "depends_on": ["network"], "working_directory": "units/compute"},
    )
    result = runner.invoke(app, ["units", "list"])
    assert result.exit_code == 0, result.output
    assert "units/[bold]net" in result.stdout and "compute" in result.stdout


def test_an_invalid_units_file_exits_two_with_nothing_on_stdout(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (repo / ".iltero" / "units.json").write_text('{"version": 1, "units": []}', encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["iltero", "units", "list", "--format", "json"])
    code = cli._run()
    captured = capsys.readouterr()
    assert (code, captured.out) == (2, "")
    assert "units.json" in captured.err


# Each command that takes --unit, with the other options it needs to start.
_UNIT_COMMANDS = {
    "record build": ["record", "build", "--out", "out"],
    "identity extract": ["identity", "extract", "--state", "state.json", "--out", "out"],
}


@pytest.mark.parametrize("command", list(_UNIT_COMMANDS))
@pytest.mark.parametrize("unit", [None, "compute"])
def test_every_command_that_takes_a_unit_refuses_one_the_units_file_does_not_list(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], command: str, unit: str | None
) -> None:
    _write_units(repo, {"name": "network", "depends_on": [], "working_directory": "units/network"})
    given = [] if unit is None else ["--unit", unit]
    monkeypatch.setattr(sys, "argv", ["iltero", *_UNIT_COMMANDS[command], *given])
    code = cli._run()
    assert code == 2
    assert "Pass --unit with one of: network" in capsys.readouterr().err
    assert not (repo / "out").exists()
