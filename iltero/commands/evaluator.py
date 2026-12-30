"""``iltero evaluator pin``: the evaluator release the installed contract pins, for a pipeline to download and check.

The text output is one line, ``<release tag> <asset> <sha256>``, for a script to read. Exits ``0`` when it prints the
pin, ``2`` for a platform the pin does not name, ``4`` when the installed contract has no metadata to check, and ``9``
when the contract differs from its own file list or a field of the pin has an unexpected shape. On every failure it
prints nothing on stdout.
"""

from __future__ import annotations

from typing import Annotated

import typer

from iltero.assurance.evaluation.pin import evaluator_pin
from iltero.commands._params import FORMAT, Format
from iltero.core.console import print_ci_line, print_json

app = typer.Typer(
    no_args_is_help=True, help="Show the pinned release of Open Policy Agent, the program that evaluates assertions."
)

_PLATFORM = typer.Option(
    "--platform",
    help="The platform, as the pin names it, such as linux-x86_64 (default: this machine).",
    show_default=False,
)


@app.command("pin")
def pin(
    platform: Annotated[str | None, _PLATFORM] = None,
    output_format: Annotated[Format, FORMAT] = Format.TEXT,
) -> None:
    """Print the pinned evaluator release for a platform: its release tag, file name and SHA-256 digest.

    A pipeline uses them to download the evaluator and check the file.
    """
    pinned = evaluator_pin(platform)
    if output_format is Format.JSON:
        print_json(
            {
                "platform": pinned.platform,
                "release_tag": pinned.release_tag,
                "asset": pinned.asset,
                "sha256": pinned.sha256,
            }
        )
    else:
        print_ci_line(f"{pinned.release_tag} {pinned.asset} {pinned.sha256}")
