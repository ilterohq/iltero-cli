"""One spelling for choosing how a command prints its result: ``--format``, on every command that has one."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
import typer
from typer.testing import CliRunner

from iltero.cli import app
from iltero.commands._params import Format
from iltero.commands.environment import DetectFormat
from iltero.core.ci import CI_PROVIDERS
from iltero.core.exit_codes import ExitCode

runner = CliRunner()
# Any name an option choosing the output could be spelled with.
SPELLINGS = frozenset({"--format", "--json", "--output", "-o", "-f"})
# Commands that print a machine-readable result, and the formats each accepts.
FORMATS = {
    "audit package": ["text", "json"],
    "audit runs": ["text", "json"],
    "image admission check": ["text", "json"],
    "image statement": ["text", "json"],
    "assertions validate": ["text", "json"],
    "assertions digest": ["text", "json"],
    "assertions compile": ["text", "json"],
    "doctor": ["text", "json"],
    "evaluator pin": ["text", "json"],
    "scanners install": ["text", "json"],
    "record verify": ["text", "json"],
    "record scope": ["text", "json"],
    "record replay": ["text", "json"],
    "record report": ["markdown", "html", "sarif"],
    "environment detect": ["text", "json", "github-actions"],
    "storage fetch": ["text", "json"],
    "keys fetch": ["text", "json"],
    "units list": ["text", "json"],
    "config show": ["text", "json"],
    "iac check": ["text", "json"],
    "iac runtime check": ["text", "json"],
    "image check": ["text", "json"],
    "image scan": ["text", "json"],
    "run close": ["text", "json"],
}


def _commands(command: Any, prefix: str = "") -> Iterator[tuple[str, Any]]:
    """Every leaf command, by its full name; read by attribute, since Typer keeps its click types private."""
    if hasattr(command, "commands"):
        for name, sub in command.commands.items():
            yield from _commands(sub, f"{prefix} {name}".strip())
    else:
        yield prefix, command


def _format_options() -> dict[str, list[str]]:
    """Every option that picks how a command prints, by the names it could be spelled with; each must be --format."""
    found: dict[str, list[str]] = {}
    for name, command in _commands(typer.main.get_command(app)):
        for param in command.params:
            if set(getattr(param, "opts", ())) & SPELLINGS:
                assert param.opts == ["--format"], (name, param.opts)
                found[name] = list(param.type.choices)
    return found


def test_every_command_with_a_machine_readable_result_takes_format() -> None:
    assert _format_options() == FORMATS


def test_detect_writes_the_shared_formats_and_one_for_each_ci_provider() -> None:
    expected = {*(f.value for f in Format), *(p.cli_format for p in CI_PROVIDERS.values())}
    assert {f.value for f in DetectFormat} == expected


def test_no_ci_provider_takes_a_shared_format_value() -> None:
    assert {p.cli_format for p in CI_PROVIDERS.values()}.isdisjoint(f.value for f in Format)


@pytest.mark.parametrize(
    "args",
    [
        ["doctor", "--json"],
        ["assertions", "validate", "assertions", "--json"],
        ["record", "verify", "car.json", "--output", "json"],
        ["record", "replay", "car.json", "--output", "json"],
    ],
    ids=["doctor --json", "assertions --json", "record verify --output", "record replay --output"],
)
def test_an_old_spelling_is_a_usage_error(args: list[str]) -> None:
    assert runner.invoke(app, args).exit_code == ExitCode.USAGE_ERROR


def test_a_format_a_command_does_not_write_is_a_usage_error() -> None:
    assert runner.invoke(app, ["doctor", "--format", "github-actions"]).exit_code == ExitCode.USAGE_ERROR
