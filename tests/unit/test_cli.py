"""The entry point: every way out is a table exit code, and nothing unsanitised reaches the console."""

from __future__ import annotations

import importlib
import importlib.metadata
import io
import os
import sys
import tomllib
from collections.abc import Callable
from importlib.metadata import PackageNotFoundError
from pathlib import Path
from typing import Any

import pytest
import typer.main
from typer.testing import CliRunner

from iltero import cli
from iltero import version as version_mod
from iltero.core.console import print_info
from iltero.core.exceptions import UsageError
from iltero.core.exit_codes import ExitCode
from iltero.version import __version__

runner = CliRunner()
Capture = pytest.CaptureFixture[str]


def test_version() -> None:
    result = runner.invoke(cli.app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"iltero {__version__}"


def test_no_arguments_shows_help() -> None:
    result = runner.invoke(cli.app, [])
    assert "Usage" in result.output


def test_a_usage_error_exits_2() -> None:
    assert runner.invoke(cli.app, ["--bogus"]).exit_code == ExitCode.USAGE_ERROR
    assert runner.invoke(cli.app, ["doctor", "stray"]).exit_code == ExitCode.USAGE_ERROR


def _run_main(monkeypatch: pytest.MonkeyPatch, capsys: Capture, raising: Callable[[], None]) -> tuple[int, str]:
    monkeypatch.setattr(cli, "app", raising)
    with pytest.raises(SystemExit) as info:
        cli.cli_main()
    return int(info.value.code), capsys.readouterr().err  # type: ignore[arg-type]


def test_a_character_stdout_cannot_encode_does_not_stop_the_command(monkeypatch: pytest.MonkeyPatch) -> None:
    stdout = io.TextIOWrapper(io.BytesIO(), encoding="latin-1")
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(cli, "app", lambda: print_info("empty — cell"))
    assert cli._run() == ExitCode.OK
    stdout.flush()
    assert stdout.buffer.getvalue() == f"empty ? cell{os.linesep}".encode()


def test_an_iltero_error_exits_with_its_code(monkeypatch: pytest.MonkeyPatch, capsys: Capture) -> None:
    def app() -> None:
        raise UsageError("bad flag ilt_abc123def456")

    code, err = _run_main(monkeypatch, capsys, app)
    assert code == ExitCode.USAGE_ERROR
    assert "abc123def456" not in err and "bad flag" in err


def test_an_unexpected_exception_exits_four_never_one(monkeypatch: pytest.MonkeyPatch, capsys: Capture) -> None:
    def app() -> None:
        raise RuntimeError("boom at /Users/alice/x")

    code, err = _run_main(monkeypatch, capsys, app)
    assert code == ExitCode.EVALUATOR_ERROR
    assert "alice" not in err and "boom" not in err and "RuntimeError" in err and "--debug" in err


def test_an_interrupt_exits_130(monkeypatch: pytest.MonkeyPatch, capsys: Capture) -> None:
    def app() -> None:
        raise KeyboardInterrupt

    assert _run_main(monkeypatch, capsys, app)[0] == 130


def test_an_interrupt_inside_a_real_command_exits_130(monkeypatch: pytest.MonkeyPatch, capsys: Capture) -> None:
    """Typer maps the interrupt itself; a dependency change must not turn it into exit 1."""

    def interrupted() -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr("sys.argv", ["iltero"])
    fresh = typer.Typer(pretty_exceptions_enable=False)
    fresh.command()(interrupted)
    monkeypatch.setattr(cli, "app", fresh)
    with pytest.raises(SystemExit) as info:
        cli.cli_main()
    assert info.value.code == 130


def test_error_messages_are_neutralised_for_the_console(monkeypatch: pytest.MonkeyPatch, capsys: Capture) -> None:
    def app() -> None:
        raise UsageError("x\n::error::forged\x1b[2J")

    _, err = _run_main(monkeypatch, capsys, app)
    assert not any(line.lstrip().startswith("::") for line in err.splitlines())
    assert "\x1b[2J" not in err


def test_a_closed_stderr_does_not_change_the_exit_code(monkeypatch: pytest.MonkeyPatch, capsys: Capture) -> None:
    def app() -> None:
        raise UsageError("x")

    def broken(message: str) -> None:
        raise OSError(32, "Broken pipe")

    monkeypatch.setattr(cli, "print_error", broken)
    assert _run_main(monkeypatch, capsys, app)[0] == ExitCode.USAGE_ERROR


def test_debug_traceback_is_sanitised_and_kept_line_by_line(monkeypatch: pytest.MonkeyPatch, capsys: Capture) -> None:
    def app() -> None:
        raise RuntimeError("token ilt_secret123456 leaked")

    monkeypatch.setattr(cli, "_debug", True)
    _, err = _run_main(monkeypatch, capsys, app)
    assert "Traceback" in err and "secret123456" not in err
    assert "raise RuntimeError" in err  # the innermost frame survives


def test_no_option_carries_a_token_value() -> None:
    """The offline promise: no option on the root or its commands takes a credential."""
    params = _all_params(cli.app)
    assert params
    for param in params:
        if getattr(param, "is_flag", False):
            continue
        # The signing keys file holds public keys only, so naming it gives no credential.
        if getattr(param, "opts", []) == ["--signing-keys-file"]:
            continue
        names = [
            *getattr(param, "opts", []),
            *getattr(param, "secondary_opts", []),
            getattr(param, "envvar", None) or "",
        ]
        assert not any(marker in str(name).upper() for name in names for marker in ("TOKEN", "SECRET", "KEY")), names


def _all_params(app: Any) -> list[Any]:
    command = typer.main.get_command(app)
    found: list[Any] = []

    def walk(cmd: Any) -> None:
        found.extend(getattr(cmd, "params", []))
        for sub in getattr(cmd, "commands", {}).values():
            walk(sub)

    walk(command)
    return found


def test_the_version_is_read_under_the_name_the_project_is_published_as(monkeypatch: pytest.MonkeyPatch) -> None:
    project = tomllib.loads((Path(__file__).parents[2] / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    asked: list[str] = []

    def installed(name: str) -> str:
        asked.append(name)
        return "1.2.3"

    monkeypatch.setattr(importlib.metadata, "version", installed)
    try:
        importlib.reload(version_mod)
        assert asked == [project["name"]] and version_mod.__version__ == "1.2.3"
    finally:
        monkeypatch.undo()
        importlib.reload(version_mod)


def test_version_fallback_when_not_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(name: str) -> str:
        raise PackageNotFoundError(name)

    monkeypatch.setattr(importlib.metadata, "version", missing)
    try:
        importlib.reload(version_mod)
        assert version_mod.__version__ == "0.0.0+unknown"
    finally:
        monkeypatch.undo()
        importlib.reload(version_mod)
