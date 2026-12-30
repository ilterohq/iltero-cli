"""``iltero state check``: refuse a unit whose state would be lost with its working directory.

A pipeline runs it after the IaC tool has set up the unit's working
directory, and before it deploys. It reads only what the setup recorded, and
never runs the tool.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated

import typer

from iltero.assurance.iac.state_store import check_state_store
from iltero.assurance.iac.tools import project_tool
from iltero.commands.iac.options import SETUP_COMMANDS, TOOL_NAMES
from iltero.config.load import load_found
from iltero.core.console import print_info

app = typer.Typer(no_args_is_help=True, help=f"Check where {TOOL_NAMES} keeps a unit's state.")

_DIR = typer.Option(
    "--working-directory",
    help=f"The unit's working directory, where {SETUP_COMMANDS} has run.",
    exists=True,
    file_okay=False,
    show_default=False,
)


@app.command("check")
def check(directory: Annotated[Path, _DIR]) -> None:
    """Pass when the state is kept outside the working directory, and fail when it would be lost with it.

    Run it after the IaC tool sets up that folder, and before you deploy.
    """
    print_info(check_state_store(project_tool(load_found(Path.cwd())), directory, os.environ))
