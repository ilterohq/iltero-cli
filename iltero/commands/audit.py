"""``iltero audit``: check the documents an auditor receives from the server.

``audit package`` reads the package's archive, checks its list of files (signed, or unsigned with ``--unsigned``)
against the files it holds, checks each run it holds, and compares the runs with the run lists of its period.
``audit runs`` checks run lists, the chain they make, and the run statements and records given beside them. Neither
needs a network. ``audit package`` writes the run and run list files to a private scratch folder and removes them
when it ends.
"""

from __future__ import annotations

import dataclasses
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import Annotated

import typer
from iltero_schemas.trust import SigningKeysFile

from iltero.assurance.car.audit_package.package_files import plan_outputs, utc_now, write_outputs
from iltero.assurance.car.audit_package.read import AuditPackageRefusedError
from iltero.assurance.car.audit_package.render import (
    render_package_json,
    render_package_text,
)
from iltero.assurance.car.audit_package.render_refusal import render_refusal_json, render_refusal_text
from iltero.assurance.car.audit_package.verify import verify_audit_package
from iltero.assurance.car.run_list.check import check_run_lists
from iltero.assurance.car.run_list.render import render_run_lists_json, render_run_lists_text
from iltero.commands._params import FORMAT, SIGNING_KEYS_FILE, Format, root_options, signing_keys_source, validated
from iltero.commands._shown import shown
from iltero.core.exit_codes import ExitCode, highest
from iltero.core.fs import chosen_scratch_dir
from iltero.core.settings import IlteroSettings
from iltero.core.validation import validate_organization_id

app = typer.Typer(no_args_is_help=True, help="Check the documents an auditor receives from the server.")

_PACKAGE = typer.Argument(
    help="The audit package archive, a .tar.gz file.", exists=True, dir_okay=False, show_default=False
)
_PACKAGE_RUN_LISTS = typer.Option(
    "--run-list",
    help="A run list to compare the package's runs with, in addition to those the package holds. Repeatable.",
    exists=True,
    dir_okay=False,
    show_default=False,
)
_CITED_FILES = typer.Option(
    "--cited-files",
    help=(
        "A folder of files the package does not hold: files its records cite, and other records the run accepts. "
        "Lay it out as the run's storage does. A file is at <folder>/<run id>/<sha256 hex>/<path as the record names "
        "it>. A record is at <folder>/<run id>/<sha256 hex>/car.json."
    ),
    exists=True,
    file_okay=False,
    resolve_path=False,
    show_default=False,
)
_OUT = typer.Option(
    "--out",
    help=(
        "A folder to write population.csv and period-report.json to. For an unsigned package, the names are "
        "unsigned-population.csv and unsigned-period-report.json. The files go in a subfolder named by the UTC date "
        "of the check, <folder>/<YYYY-MM-DD>/. The CLI never replaces a file."
    ),
    file_okay=False,
    resolve_path=False,
    show_default=False,
)
_UNSIGNED = typer.Option(
    "--unsigned",
    help="Read an audit package that is not signed. Without this option, the command reads only a signed package.",
)
_RUN_LISTS = typer.Argument(help="One or more run list files.", exists=True, dir_okay=False, show_default=False)
_RUN_STATEMENTS = typer.Option(
    "--run-statement",
    help="A run statement to check against the run lists. Repeatable.",
    exists=True,
    dir_okay=False,
    show_default=False,
)
_ORGANIZATION = typer.Option(
    "--organization",
    help="The ID of the organization to check the run lists for.",
    callback=validated(validate_organization_id, "--organization"),
    show_default=False,
)
_RECORDS = typer.Option(
    "--record",
    help="A record (a record package, a unit folder or a car.json) to check against the run lists. Repeatable.",
    exists=True,
    show_default=False,
)


def _show_refusal(
    error: AuditPackageRefusedError, output_format: Format, shown_as: str, file: SigningKeysFile, checked_at: datetime
) -> None:
    if output_format is Format.JSON:
        render_refusal_json(error, shown_as, file, checked_at)
    else:
        render_refusal_text(error, file, checked_at)


@app.command("package")
def package_command(
    ctx: typer.Context,
    package: Annotated[Path, _PACKAGE],
    output_format: Annotated[Format, FORMAT] = Format.TEXT,
    run_lists: Annotated[list[Path] | None, _PACKAGE_RUN_LISTS] = None,
    cited_files: Annotated[Path | None, _CITED_FILES] = None,
    out: Annotated[Path | None, _OUT] = None,
    unsigned: Annotated[bool, _UNSIGNED] = False,
    signing_keys_file: Annotated[Path | None, SIGNING_KEYS_FILE] = None,
) -> None:
    """Check an audit package: its list of files, each file against the list, and each run it holds.

    The command requires the server's signing keys file, also with --unsigned. Give it with --signing-keys-file or
    ILTERO_SIGNING_KEYS_FILE. It still uses an expired signing keys file, and the output says so. Without --unsigned,
    the command reads only a signed package. With --unsigned, it reads only an unsigned package.

    It also compares the package's runs with the run lists it holds and those given with --run-list. It checks the
    files each record cites, using the package and the --cited-files folder. With --out, it writes population.csv and
    period-report.json.

    Exit codes:
    0: the package is signed, and everything in it was checked and passed.
    2: no signing keys file was given, or a folder or option cannot be used.
    5: an input cannot be read or is refused, such as a signed package given with --unsigned.
    6: nothing failed, but something was not checked. An unsigned package never exits 0.
    7: a file could not be written, or --out already holds it.
    9: the archive was refused or something in it failed a check, such as an unsigned package without --unsigned.
    """
    options = root_options(ctx)
    shown_as = str(package)
    checked_at = utc_now()
    source = signing_keys_source(signing_keys_file, package, cited_files, out, *(run_lists or []))
    folder = None
    if out is not None:
        scratch = chosen_scratch_dir(options.scratch_dir, IlteroSettings().scratch_dir)
        folder = plan_outputs(out, scratch_dir=scratch, checked_at=checked_at, unsigned=unsigned)
    try:
        result = verify_audit_package(
            package,
            source,
            run_lists=run_lists or [],
            cited_files=cited_files,
            unsigned=unsigned,
            scratch_dir=options.scratch_dir,
            allow_scratch_in_working_tree=options.allow_scratch_in_working_tree,
            checked_at=checked_at,
        )
    except AuditPackageRefusedError as error:
        show_refusal = partial(_show_refusal, error, output_format, shown_as, source.required_file(), checked_at)
        raise typer.Exit(int(shown(error.code, show_refusal))) from None
    code = result.exit_code
    if folder is not None:
        written = write_outputs(folder, result.outputs)
        result = dataclasses.replace(result, written=written)
        if written.refusal is not None:
            code = highest([code, ExitCode.RECORD_NOT_SAVED])
    render = render_package_json if output_format is Format.JSON else render_package_text
    raise typer.Exit(int(shown(code, lambda: render(result, shown_as))))


@app.command("runs")
def runs_command(
    files: Annotated[list[Path], _RUN_LISTS],
    organization: Annotated[str, _ORGANIZATION],
    run_statements: Annotated[list[Path] | None, _RUN_STATEMENTS] = None,
    records: Annotated[list[Path] | None, _RECORDS] = None,
    output_format: Annotated[Format, FORMAT] = Format.TEXT,
    signing_keys_file: Annotated[Path | None, SIGNING_KEYS_FILE] = None,
) -> None:
    """Check run lists: each list's signature, the chain the lists make, and the run statements and records given.

    The command requires the server's signing keys file. It exits 2 when none is given. It still uses an expired
    signing keys file, and the output says so.

    A run list is the server's signed list of every run it opened for one organization in one month, chained to the
    previous month. Every check is made for the organization given with --organization. The command exits 0 when
    every list verifies and nothing given disagrees with the lists. It exits 9 when a list fails a check or something
    disagrees with the lists, 6 when a run statement or record was not compared with a run list, and 5 when a file is
    not a run list, a run statement or a record this version reads.
    """
    result = check_run_lists(
        files,
        run_statements or [],
        records or [],
        signing_keys_source(signing_keys_file, *files, *(run_statements or []), *(records or [])),
        organization,
    )
    render = render_run_lists_json if output_format is Format.JSON else render_run_lists_text
    raise typer.Exit(int(shown(result.exit_code, lambda: render(result))))
