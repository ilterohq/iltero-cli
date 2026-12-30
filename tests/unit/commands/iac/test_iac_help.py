"""The help names the IaC tool the CLI reads, and the commands that write its files, from the tool registry."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import typer

from iltero import cli
from iltero.assurance.iac.tools import DEFAULT_IAC_TOOL, IAC_TOOLS

TOOL = IAC_TOOLS[DEFAULT_IAC_TOOL]
COMMANDS_DIR = Path(cli.__file__).parent / "commands"
ROOT = typer.main.get_command(cli.app)


def _command(*path: str) -> Any:
    """One command or group of the CLI, by its names; read by attribute, since Typer keeps its click types private."""
    command: Any = ROOT
    for name in path:
        command = command.commands[name]
    return command


def _option_help(path: tuple[str, ...], option: str) -> str:
    params = _command(*path).params
    return str(next(param.help for param in params if option in param.opts))


@pytest.mark.parametrize(
    ("path", "option", "command"),
    [
        (("iac", "check"), "--plan", TOOL.plan_json_command),
        (("iac", "check"), "--saved-plan", TOOL.saved_plan_command),
        (("iac", "check"), "--apply-log", TOOL.apply_log_command),
        (("iac", "check"), "--state", TOOL.state_json_command),
        (("identity", "extract"), "--state", TOOL.state_json_command),
        (("state", "check"), "--working-directory", TOOL.setup_command),
    ],
)
def test_the_help_of_a_file_option_names_the_command_the_registry_gives(
    path: tuple[str, ...], option: str, command: str
) -> None:
    assert command in _option_help(path, option)


@pytest.mark.parametrize("group", ["identity", "state"])
def test_a_group_help_names_the_tool_the_registry_gives(group: str) -> None:
    assert TOOL.display_name in str(_command(group).help)


def test_no_command_module_names_an_iac_tool_itself() -> None:
    sources = [cli.__file__, *COMMANDS_DIR.rglob("*.py")]
    for source in sources:
        text = Path(source).read_text(encoding="utf-8").lower()
        for tool in IAC_TOOLS.values():
            assert tool.name.lower() not in text, source
            assert tool.display_name.lower() not in text, source
