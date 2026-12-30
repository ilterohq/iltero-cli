"""``iltero config show``: whether the project is linked to a server, as JSON on stdout or as text."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from iltero import cli
from iltero.cli import app
from tests.conftest import LINKED_STACK_ID, PLATFORM_SECTION, PROJECT_CONFIG

runner = CliRunner()


def _project(root: Path, *, linked: bool) -> Path:
    (root / ".iltero").mkdir(parents=True)
    text = PROJECT_CONFIG + (PLATFORM_SECTION if linked else "")
    (root / ".iltero" / "config.yml").write_text(text, encoding="utf-8")
    return root


def test_a_linked_project_shows_its_server_organization_and_stack(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(_project(tmp_path / "repo", linked=True))
    result = runner.invoke(app, ["config", "show", "--format", "json"])
    assert result.exit_code == 0, result.output
    shown = json.loads(result.stdout)
    assert (shown["linked"], shown["stack_id"]) == (True, LINKED_STACK_ID)
    assert "api_url" not in shown, "a pipeline must never take the server address from a repository file"
    assert shown["config"]["path"] == ".iltero/config.yml" and shown["config"]["digest"].startswith("sha256:")


def test_an_unlinked_project_shows_no_server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(_project(tmp_path / "repo", linked=False))
    shown = json.loads(runner.invoke(app, ["config", "show", "--format", "json"]).stdout)
    assert (shown["linked"], shown["organization_id"], shown["stack_id"]) == (False, None, None)
    text = runner.invoke(app, ["config", "show"]).stdout
    assert "linked to a server: no" in text


def test_no_configuration_exits_two_with_nothing_on_stdout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "empty").mkdir()
    monkeypatch.chdir(tmp_path / "empty")
    monkeypatch.setattr(sys, "argv", ["iltero", "config", "show", "--format", "json"])
    code = cli._run()
    captured = capsys.readouterr()
    assert (code, captured.out) == (2, "") and "found no .iltero/config.yml" in captured.err
