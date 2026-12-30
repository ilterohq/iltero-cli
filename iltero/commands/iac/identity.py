"""``iltero identity extract``: which cloud resource each resource of a unit is.

It reads the state an apply left, as JSON, and writes one
document: every managed resource, resolved to the cloud resource it created or
listed as unresolved with the reason. Only identifiers leave the state; the
state itself is never kept. What an apply removed is listed only by
``iac check --stage post_deploy``, where the apply log shows it happened.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from iltero.assurance.iac.identity_extract import extract_identities
from iltero.assurance.iac.tools import project_tool
from iltero.assurance.redaction.policy import policy_from_config
from iltero.commands._params import root_options, validated
from iltero.commands.iac.options import STATE_JSON_COMMANDS, TOOL_NAMES
from iltero.config.sources import loaded_config
from iltero.config.units import check_unit
from iltero.core.console import print_info, print_warning
from iltero.core.fs import resolve_out_dir, resolve_scratch_dir
from iltero.core.settings import IlteroSettings
from iltero.core.validation import DEFAULT_UNIT, validate_unit_name

app = typer.Typer(no_args_is_help=True, help=f"Find which cloud resource each {TOOL_NAMES} resource is.")

_STATE = typer.Option(
    "--state", help=f"The state, as JSON ({STATE_JSON_COMMANDS}).", show_default=False, readable=False
)
_OUT = typer.Option("--out", help="Folder to write the resource identities document under.", show_default=False)
_UNIT = typer.Option("--unit", help="The unit the state belongs to.", callback=validated(validate_unit_name, "--unit"))


@app.command("extract")
def extract(
    ctx: typer.Context,
    state: Annotated[Path, _STATE],
    out: Annotated[Path, _OUT],
    unit: Annotated[str, _UNIT] = DEFAULT_UNIT,
) -> None:
    """Write a document that names the cloud resource of each resource in the state, or why it cannot be named.

    Run it on the state an apply left.
    """
    project = loaded_config(None)
    check_unit(project, unit)
    options = root_options(ctx)
    settings = IlteroSettings()
    scratch_dir = resolve_scratch_dir(
        options.scratch_dir,
        settings.scratch_dir,
        workspace=Path.cwd(),
        allow_scratch_in_working_tree=options.allow_scratch_in_working_tree,
    )
    out_dir = resolve_out_dir(out, scratch_dir=scratch_dir)
    # The state is named by its digest under the project's redaction policy, as a record of the project names it.
    policy = policy_from_config(project.config.redaction if project is not None else None)
    extracted = extract_identities(state, project_tool(project), unit, out_dir, policy)
    for line in extracted.lines:
        print_info(line)
    for warning in extracted.warnings:
        print_warning(warning)
    print_info(f"Wrote the resource identities document to {extracted.path}.")
