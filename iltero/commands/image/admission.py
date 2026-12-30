"""``iltero image admission check``: decide whether to admit an image a tracked build checked.

The program that fetched the build's record attached to the image gives the CLI that manifest, the two files it names
and an expectations file. The check reads no network and no registry. It exits 0 only when the image is admitted.
"""

from __future__ import annotations

import re
from dataclasses import asdict
from pathlib import Path
from typing import Annotated, Any, Final

import typer
from iltero_schemas.models.common.fields import DIGEST_PATTERN

from iltero.assurance.car.audit_package.signing_keys_report import signing_keys_file_json
from iltero.assurance.image.build.admission import (
    AdmissionFiles,
    admission_file_notes,
    decide_admission,
    render_admission_text,
)
from iltero.commands._params import FORMAT, SIGNING_KEYS_FILE, Format, signing_keys_source, validated
from iltero.commands._shown import shown
from iltero.core.console import print_json
from iltero.core.exceptions import UsageError
from iltero.core.exit_codes import ExitCode

# The contract's pattern is anchored with ^ and $. fullmatch also refuses a trailing newline, which $ lets through.
_DIGEST: Final = re.compile(DIGEST_PATTERN)


def _validate_digest(value: str, *, field: str) -> str:
    if not _DIGEST.fullmatch(value):
        raise UsageError(f"{field}: Give the image digest as sha256: followed by 64 lowercase hexadecimal digits.")
    return value


def _file_option(name: str, help_text: str) -> Any:
    return typer.Option(name, help=help_text, exists=True, dir_okay=False, show_default=False)


_IMAGE = typer.Option(
    "--image",
    help="The digest of the image to decide on (sha256:…): the image's index, or one of its platform images.",
    show_default=False,
    callback=validated(_validate_digest, "--image"),
)
_MANIFEST = _file_option("--manifest", "The manifest file that attaches the build's record to the image.")
_RECORD = _file_option("--record", "The build's record, the first file the manifest names.")
_STATEMENT = _file_option("--statement", "The run statement, the second file the manifest names.")
_EXPECTATIONS = _file_option(
    "--expectations",
    "A file that says what to expect of the build: its server, organization, repositories and assertions.",
)

app = typer.Typer(
    no_args_is_help=True, help="Decide whether to admit an image from a tracked build, a build run the server opened."
)


@app.command("check")
def check(
    image: Annotated[str, _IMAGE],
    manifest: Annotated[Path, _MANIFEST],
    record: Annotated[Path, _RECORD],
    statement: Annotated[Path, _STATEMENT],
    expectations: Annotated[Path, _EXPECTATIONS],
    output_format: Annotated[Format, FORMAT] = Format.TEXT,
    signing_keys_file: Annotated[Path | None, SIGNING_KEYS_FILE] = None,
) -> None:
    """Decide whether to admit the image from the build's record attached to it and its run statement.

    Every non-zero exit means "not admitted".

    The command requires the server's signing keys file, which must not have expired. It exits 2 when none is given
    and 5 when the file has expired.

    The command exits 0 when the image is admitted and 1 when it is not. It exits 5 when a file cannot be read, is
    larger than its limit, or holds expectations this CLI does not accept. It exits 4 when the decision could not be
    made, which also means not admitted.
    """
    files = AdmissionFiles(image, manifest, record, statement, expectations)
    source = signing_keys_source(signing_keys_file, manifest, record, statement, expectations)
    decision, statement_read = decide_admission(files, source)
    signing_keys = source.required_file()
    code = ExitCode.OK if decision.admitted else ExitCode.ASSERTION_FAILED
    notes = admission_file_notes(decision, signing_keys, statement_read)
    document = asdict(decision) | {
        "signing_keys_file": signing_keys_file_json(signing_keys),
        "signing_keys_file_notes": notes,
    }
    show = (
        (lambda: print_json(document))
        if output_format is Format.JSON
        else (lambda: render_admission_text(decision, signing_keys, notes))
    )
    raise typer.Exit(int(shown(code, show)))
