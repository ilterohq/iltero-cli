"""``iltero run``: the commands for a tracked run as a whole.

A run is never opened by a command of its own. Each stage's ``iac check`` in
a project linked to a server asks the server for its run token, and the
server finds the run of the job's pipeline run, or opens one. ``iltero run
close`` closes it.
"""

from __future__ import annotations

import typer

from iltero.commands.platform.close import close_command

app = typer.Typer(no_args_is_help=True)
app.command("close")(close_command)
