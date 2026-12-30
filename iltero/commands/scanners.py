"""``iltero scanners install``: put the scanners the CLI runs at a stage in the cache.

A setup step runs it once per job, before the stage. ``--change-type`` and ``--stage`` name the stage. The command
installs the pinned scanners the CLI runs itself at that stage, and none at a stage where it runs none, which it says
and exits ``0``. For each scanner, it downloads the release the installed contract pins when the cache does not hold it
yet, checks each file against the pin, and unpacks it into the cache. A scanner already in the cache is checked and
not downloaded again. The cache folder is ``ILTERO_CACHE_DIR``, or ``~/.iltero/cache``.

Exits ``0`` when every scanner it installs is in the cache and matches the pin, ``2`` for a cache folder it cannot use
or a change type or stage it does not know, ``4`` when a download or the install fails or the pin has no release for
this machine, ``7`` when the cache cannot be written, and ``9`` when a downloaded file or a copy already in the cache
differs from the pin.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from types import MappingProxyType
from typing import Annotated, Final

import typer
from iltero_schemas.models.common.assertion import Stage, stage_name

from iltero.assurance.scanners.install_plan import scanners_at
from iltero.assurance.scanners.run_stages import CONTRACT_NAME_OF, ChangeTypeWord
from iltero.cloud.download import Downloader
from iltero.cloud.scanner_install import install_pinned_scanners
from iltero.commands._params import FORMAT, Format
from iltero.config.load import repository_of_current_folder
from iltero.core.cache import chosen_cache_dir, create_cache_dir
from iltero.core.console import print_info, print_json
from iltero.core.settings import IlteroSettings

app = typer.Typer(no_args_is_help=True, help="Install the scanners the CLI runs itself at a stage.")


# How a message says each change type.
AS_SAID: Final[Mapping[ChangeTypeWord, str]] = MappingProxyType(
    {ChangeTypeWord.IAC: "an IaC change", ChangeTypeWord.IMAGE: "an image change"}
)
CHANGE_TYPE = typer.Option("--change-type", help="What the run changes: iac (infrastructure as code) or image.")
STAGE = typer.Option("--stage", help="The stage of the run that the scanners are for.")


@app.command("install")
def install(
    change_type: Annotated[ChangeTypeWord, CHANGE_TYPE],
    stage: Annotated[Stage, STAGE],
    output_format: Annotated[Format, FORMAT] = Format.TEXT,
) -> None:
    """Download the pinned scanners that a stage runs, check them and install them in the cache.

    Run it once in each job, before the stage.
    """
    tools = scanners_at(CONTRACT_NAME_OF[change_type], stage)
    if not tools:
        if output_format is Format.JSON:
            print_json({"cache_dir": None, "scanners": []})
        else:
            print_info(
                f"The CLI runs no pinned scanner at the {stage_name(stage)} stage of {AS_SAID[change_type]}. "
                "It installs nothing."
            )
        return
    configured = IlteroSettings().cache_dir
    cache_dir = chosen_cache_dir(configured, repository=repository_of_current_folder())
    create_cache_dir(cache_dir, explicit=configured is not None)
    with Downloader(os.environ) as downloader:
        installed = install_pinned_scanners(downloader, cache_dir, tools)
    if output_format is Format.JSON:
        print_json(
            {"cache_dir": str(cache_dir), "scanners": [{"tool": s.tool, "version": s.version} for s in installed]}
        )
        return
    for scanner in installed:
        print_info(f"The pinned {scanner.tool} {scanner.version} is installed and matches the pin.")
    print_info(f"Cache folder: {cache_dir}")
