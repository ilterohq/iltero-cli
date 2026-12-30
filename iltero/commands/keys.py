"""``iltero keys fetch``: write the signing keys file of the server a project is linked to.

The file lists the public keys that server signs with. The request carries no token. The bytes written are the bytes
received, to a new file only its owner can read and write.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated, Any

import typer
from iltero_schemas.canonical import now_rfc3339_milliseconds

from iltero.assurance.bundle.signing_keys import (
    check_new_file_place,
    refuse_empty_setting,
    signing_keys_file_expired,
)
from iltero.cloud.signing_keys_file import fetch_from_linked_server
from iltero.commands._params import CONFIG, FORMAT, Format
from iltero.commands._shown import shown
from iltero.config.link import require_link
from iltero.config.sources import loaded_config
from iltero.core.console import print_detail, print_info, print_json, print_warning
from iltero.core.exit_codes import ExitCode
from iltero.core.fs import create_new

app = typer.Typer(no_args_is_help=True, help="Get the server's signing keys file.")

_FILE = typer.Option(
    "--file",
    help="Where to write the file. Nothing may be there yet, and its folder must exist.",
    show_default=False,
)
# Only the owner may read and write the file.
_MODE = 0o600


def _print_written(document: dict[str, Any]) -> None:
    print_info(f"Wrote the signing keys file to {document['path']}.")
    print_detail("Downloaded from", document["downloaded_from"])
    print_detail("Server", document["server"])
    print_detail("Operator", document["operator"])
    print_detail("Issued at", document["issued_at"])
    print_detail("Expires at", document["expires_at"] or "no expiry date")
    print_detail("Digest", document["digest"])


@app.command("fetch")
def fetch(
    file: Annotated[Path, _FILE],
    config: Annotated[Path | None, CONFIG] = None,
    output_format: Annotated[Format, FORMAT] = Format.TEXT,
) -> None:
    """Download the signing keys file of the linked server and write it to --file.

    Give the file to a later command with ILTERO_SIGNING_KEYS_FILE or --signing-keys-file. Keep it outside the
    repository and apart from records. A file that has expired is written, and the command says so.

    The command exits 0 when it wrote the file. It exits 2 when the project is not linked, an option is wrong,
    ILTERO_SIGNING_KEYS_FILE is set but empty, or --file already exists or is inside the repository in CI. It exits 4
    when the answer is not a signing keys file this CLI accepts. It exits 7 when the server could not be reached,
    refused the request or publishes no file, and when the file could not be written.
    """
    link = require_link(loaded_config(config), "downloading the signing keys file")
    refuse_empty_setting(os.environ)
    path = file.expanduser()
    check_new_file_place(path, os.environ, config_file=config)
    downloaded = fetch_from_linked_server(link, os.environ)
    create_new(path, downloaded.data, mode=_MODE)
    found = downloaded.file
    if found.has_expired(now_rfc3339_milliseconds()):
        print_warning(signing_keys_file_expired(found, downloaded_from=downloaded.address))
    document = {
        "path": str(path.resolve()),
        "downloaded_from": downloaded.address,
        "server": found.server,
        "operator": found.operator,
        "issued_at": found.issued_at,
        "expires_at": found.expires_at,
        "digest": found.file_digest,
        "exit_code": int(ExitCode.OK),
    }
    show = (lambda: print_json(document)) if output_format is Format.JSON else (lambda: _print_written(document))
    raise typer.Exit(int(shown(ExitCode.OK, show)))
