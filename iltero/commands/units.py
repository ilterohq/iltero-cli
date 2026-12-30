"""``iltero units list``: the project's units, in the order to deploy them.

The units come from ``.iltero/units.json``. A project without that file has
one unit, ``root``, whose code is the project itself. With ``--format json``
standard output carries only a JSON array, one object per unit, so a
pipeline can loop over it.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from iltero.commands._params import CONFIG, FORMAT, Format
from iltero.config.sources import loaded_config
from iltero.config.units import project_units
from iltero.core.console import console, create_table, format_cell_value, print_json

app = typer.Typer(no_args_is_help=True)


@app.command("list")
def list_units(
    config: Annotated[Path | None, CONFIG] = None,
    output_format: Annotated[Format, FORMAT] = Format.TEXT,
) -> None:
    """Print the project's units, each after the units it depends on."""
    units = project_units(loaded_config(config)).units
    if output_format is Format.JSON:
        print_json(
            [
                {"name": u.name, "depends_on": list(u.depends_on), "working_directory": u.working_directory}
                for u in units
            ]
        )
        return
    table = create_table("Unit", "Folder", "Depends on")
    for unit in units:
        cells = (unit.name, unit.working_directory, ", ".join(unit.depends_on) or "-")
        table.add_row(*(format_cell_value(cell) for cell in cells))
    console.print(table)
