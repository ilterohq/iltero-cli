"""``iltero config show``: the project's configuration as the CLI reads it, and whether it is linked to a server.

A pipeline asks this command, so it never reads ``.iltero/config.yml`` itself.
With ``--format json`` standard output carries only one JSON object. It
leaves out the server address the file names: a credential goes only to the
``ILTERO_API_URL`` setting, never to an address a repository file chose.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

import typer

from iltero.commands._params import CONFIG, FORMAT, Format
from iltero.config.link import link_of
from iltero.config.load import CONFIG_DIR, CONFIG_FILE
from iltero.config.sources import loaded_config
from iltero.core.console import print_info, print_json, print_styled
from iltero.core.exceptions import UsageError

app = typer.Typer(no_args_is_help=True)


@app.command("show")
def show(
    config: Annotated[Path | None, CONFIG] = None,
    output_format: Annotated[Format, FORMAT] = Format.TEXT,
) -> None:
    """Print whether the project is linked to a server, and which configuration file says so."""
    loaded = loaded_config(config)
    if loaded is None:
        raise UsageError(
            f"The CLI found no {CONFIG_DIR}/{CONFIG_FILE} from the current folder. Pass --config with its path."
        )
    link = link_of(loaded)
    shown: dict[str, Any] = {
        "linked": link is not None,
        "organization_id": None if link is None else link.organization_id,
        "stack_id": None if link is None else link.stack_id,
        "config": {"path": loaded.path.relative_to(loaded.root).as_posix(), "digest": loaded.digest},
    }
    if output_format is Format.JSON:
        print_json(shown)
        return
    print_info(f"configuration: {shown['config']['path']} ({loaded.digest})")
    print_info("linked to a server: " + ("yes" if link is not None else "no"))
    if link is not None:
        print_styled(f"server named in the file: {link.api_url}", indent=2)
        print_styled(f"organization: {link.organization_id}", indent=2)
        print_styled(f"stack: {link.stack_id}", indent=2)
