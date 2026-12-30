"""``iltero image statement``: write the files a pipeline attaches to a build's image.

Run it after ``iltero run close``, in the job that built the image. It reads the records ``image check`` wrote under
``--out``, asks the server for the run's signed statement, and checks every record against it. This command catches
mistakes. Image admission is the control, and it checks the attached files again and more: the server, the build's
verdict, its evidence, its source and the image.

The command then writes its own copy of each record and of the statement, with an index, in the folder ``attach`` under
``--out``. The program that attaches them to the image reads that folder. The command writes nothing unless every
record passes, and it never writes into a folder that exists.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated, Any, NoReturn

import typer
from iltero_schemas.canonical import now_rfc3339_milliseconds

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.image.build.attachment import (
    INDEX_FILE,
    build_attachment,
    read_unit_records,
    refuse_existing_attachment,
    write_attachment,
)
from iltero.cloud.image.build_statement import NoStatement, fetch_statement, signing_keys_to_check_it
from iltero.commands._params import CONFIG, FORMAT, SIGNING_KEYS_FILE, Format, signing_keys_source
from iltero.commands._shown import shown
from iltero.config.link import require_link
from iltero.config.sources import loaded_config
from iltero.core.console import print_detail, print_error, print_info, print_json
from iltero.core.exit_codes import ExitCode


def _not_written(missing: NoStatement, output_format: Format, source: SigningKeysSource) -> NoReturn:
    """Say why nothing was written, and exit 7: the record did not reach the files that carry it."""
    print_error(missing.sentence)
    if output_format is Format.JSON:
        document = {"written": False, "reason": missing.reason, "exit_code": int(ExitCode.RECORD_NOT_SAVED)}
        print_json(document | {"signing_keys_file": source.came_from()})
    raise typer.Exit(int(ExitCode.RECORD_NOT_SAVED))


def _print_written(document: dict[str, Any]) -> None:
    print_info(f"Wrote the files to attach for run {document['run_id']} to {document['directory']}.")
    print_detail("Units", ", ".join(document["units"]))
    print_detail("Files", ", ".join(document["files"]))
    print_detail("Index", Path(document["directory"]) / INDEX_FILE)
    print_info(
        "The files are ready to attach. Image admission checks them again, with the build's verdict, evidence and "
        "source."
    )


def statement(
    out: Annotated[Path, typer.Option("--out", help="The --out folder that image check wrote the records to.")],
    config: Annotated[Path | None, CONFIG] = None,
    output_format: Annotated[Format, FORMAT] = Format.TEXT,
    signing_keys_file: Annotated[Path | None, SIGNING_KEYS_FILE] = None,
) -> None:
    """Write the files to attach to the build's image: each unit's record, the run's statement and an index.

    Run it after iltero run close, in the job that built the image. The command asks the server for the statement and
    waits for it for up to 30 minutes. It exits 0 when it wrote the files. When no signing keys file is given, it
    downloads the server's.

    It exits 7 when the CLI has no statement, or could not download the signing keys file. The JSON output gives the
    reason. It is the server's answer, or refused for a refusal, or not_reached when no usable answer came. It exits 9
    when a record does not match the statement, and 5 when a record under --out cannot be read.
    """
    link = require_link(loaded_config(config), "fetching a build run's statement")
    out_dir = out.expanduser().resolve(strict=False)
    # Everything that needs no network is checked first, so a mistake never costs a wait.
    records = read_unit_records(out_dir)
    refuse_existing_attachment(out_dir)
    source = signing_keys_source(signing_keys_file, out_dir, config_file=config)
    signing_keys = signing_keys_to_check_it(source, link, os.environ, now_rfc3339_milliseconds())
    if isinstance(signing_keys, NoStatement):
        _not_written(signing_keys, output_format, source)
    run_id = records[0].run_id
    given = fetch_statement(link, run_id)
    if isinstance(given, NoStatement):
        _not_written(given, output_format, source)
    attachment = build_attachment(records, given, signing_keys, organization_id=link.organization_id)
    directory = write_attachment(out_dir, attachment)
    document = {
        "written": True,
        "run_id": attachment.run_id,
        "directory": str(directory),
        "units": list(attachment.units),
        "files": [name for name, _ in attachment.files] + [INDEX_FILE],
        "exit_code": int(ExitCode.OK),
        "signing_keys_file": source.came_from(),
    }
    show = (lambda: print_json(document)) if output_format is Format.JSON else (lambda: _print_written(document))
    raise typer.Exit(int(shown(ExitCode.OK, show)))
