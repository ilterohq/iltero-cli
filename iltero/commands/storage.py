"""``iltero storage``: read back what was kept in the organization's own storage.

``storage fetch`` reads records, and the files they cite, with the reader's own cloud credentials, and writes them in
the folder layout ``audit package --cited-files`` reads. It is the only command that reads that storage.
"""

from __future__ import annotations

from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Annotated, cast

import typer

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.car.audit_package.read import AuditPackageRefusedError
from iltero.assurance.car.audit_package.render_refusal import render_refusal_json, render_refusal_text
from iltero.assurance.car.storage_fetch.destination import Destination, check_new_or_empty
from iltero.assurance.car.storage_fetch.fetch import exit_code_of, fetch
from iltero.assurance.car.storage_fetch.inputs import FetchInput, from_package, from_record
from iltero.assurance.car.storage_fetch.render import Summary, render_json, render_text
from iltero.assurance.car.storage_fetch.wanted import refuse_a_run_folder
from iltero.cloud.artifacts.registry import LOCATION_EXAMPLE, reader_for
from iltero.commands._params import FORMAT, SIGNING_KEYS_FILE, Format, RootOptions, root_options, signing_keys_source
from iltero.commands._shown import shown
from iltero.core.exceptions import UsageError
from iltero.core.fs import chosen_scratch_dir, resolve_out_dir
from iltero.core.settings import IlteroSettings

app = typer.Typer(no_args_is_help=True, help="Fetch records, and the files they cite, from your own storage.")

_FROM = typer.Option(
    "--from",
    help=f"Where the run folders are, for example {LOCATION_EXAMPLE}. Leave out the run folder itself.",
    show_default=False,
)
_PACKAGE = typer.Option(
    "--package",
    help="An audit package. The CLI fetches the files its records cite and the records its run statements name.",
    exists=True,
    dir_okay=False,
    show_default=False,
)
_RECORD = typer.Option(
    "--record",
    help=(
        "A record's car.json. The CLI fetches the files it cites and the record itself. It refuses a car.json taken "
        "from a record package."
    ),
    exists=True,
    dir_okay=False,
    show_default=False,
)
_OUT = typer.Option("--out", help="A new or empty folder to write the files to.", show_default=False)
_BUCKET_OWNER = typer.Option(
    "--bucket-owner",
    help="The account that must own the bucket. Default: the account of your own credentials.",
    show_default=False,
)
_UNSIGNED = typer.Option("--unsigned", help="Read an audit package that is not signed. Use it only with --package.")


def _input(
    options: RootOptions, package: Path | None, record: Path | None, unsigned: bool, source: SigningKeysSource
) -> FetchInput:
    if package is None:
        # The command has checked that exactly one of the two is given.
        return from_record(cast(Path, record))
    return from_package(
        package,
        source,
        unsigned=unsigned,
        scratch_dir=options.scratch_dir,
        allow_scratch_in_working_tree=options.allow_scratch_in_working_tree,
    )


@app.command("fetch")
def fetch_command(
    ctx: typer.Context,
    location: Annotated[str, _FROM],
    out: Annotated[Path, _OUT],
    package: Annotated[Path | None, _PACKAGE] = None,
    record: Annotated[Path | None, _RECORD] = None,
    bucket_owner: Annotated[str | None, _BUCKET_OWNER] = None,
    unsigned: Annotated[bool, _UNSIGNED] = False,
    signing_keys_file: Annotated[Path | None, SIGNING_KEYS_FILE] = None,
    output_format: Annotated[Format, FORMAT] = Format.TEXT,
) -> None:
    """Fetch records, and the files they cite, from your own storage, using your own cloud credentials.

    Give exactly one of --package and --record. The command writes each file as <run id>/<sha256 hex>/<path> under
    --out. audit package --cited-files reads that layout. The command writes a file only when its size and digest match.

    With --package, the command requires the server's signing keys file and exits 2 when none is given.

    The command exits 0 when it fetched every file. It exits 2 for a bad option or a folder that is not empty, and 4
    when the cloud provider's client library is not installed. It exits 5 for an input the CLI refuses, or when the
    files are larger than the limit of about 2.1 GiB in total. It exits 6 when a file is not in storage, and 7 when a
    file could not be read or written. It exits 9 when a file's size or digest differs, or the input fails a check.
    """
    if (package is None) == (record is None):
        raise UsageError("Give exactly one of --package and --record.")
    if record is not None and (unsigned or signing_keys_file is not None):
        raise UsageError("Use --unsigned and --signing-keys-file only with --package.")
    options = root_options(ctx)
    # A package is checked with the signing keys file, so a command with none stops here. A record needs none, and a
    # file that is given is read and named.
    source = signing_keys_source(signing_keys_file, *(each for each in (package, record) if each is not None))
    file = source.file() if package is None else source.required_file()
    reader = reader_for(location, bucket_owner)
    check_new_or_empty(out.expanduser(), shown=out)
    scratch = chosen_scratch_dir(options.scratch_dir, IlteroSettings().scratch_dir)
    resolved = resolve_out_dir(out, scratch_dir=scratch)
    try:
        wanted = _input(options, package, record, unsigned, source)
        if wanted.record_folder is not None:
            # A record's files may sit above its own folder, so that folder is known only once the record is read.
            source.keep_apart_from(wanted.record_folder)
    except AuditPackageRefusedError as error:
        # Only a package can be refused here, and a package needs the file.
        keys, refused_at = source.required_file(), datetime.now(UTC)
        if output_format is Format.JSON:
            refusal = partial(render_refusal_json, error, str(package), keys, refused_at)
        else:
            refusal = partial(render_refusal_text, error, keys, refused_at)
        raise typer.Exit(int(shown(error.code, refusal))) from None
    refuse_a_run_folder(location, wanted.files)
    checked_at = datetime.now(UTC)
    destination = Destination.create(resolved)
    results = fetch(reader, wanted.files, destination)
    summary = Summary(
        reader.provider,
        reader.location,
        resolved,
        str(record if package is None else package),
        wanted,
        results,
        checked_at,
        file,
    )
    render = render_json if output_format is Format.JSON else render_text
    raise typer.Exit(int(shown(exit_code_of(results), lambda: render(summary))))
