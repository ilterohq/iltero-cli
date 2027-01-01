"""``iltero run close``: close a tracked run and say what each unit lacked.

Run it once, from a job that runs after every other job of the pipeline, and
only when they succeeded. The CLI gets the job's own identity token from the
CI system. The server closes the run of the job's pipeline run for the
project's stack and the environment given (its runtime check run with
``--runtime-check``), for the application a build run is about, or for the
application and the environment of an image deploy run. A failed pipeline
stays open, so its failed jobs can be re-run.

A runtime check's run is also closed after a failed check, but not while a
record has no answer.
"""

from __future__ import annotations

import os
import time
from itertools import groupby
from pathlib import Path
from typing import Annotated, Final

import typer
from iltero_schemas.canonical.common.encoding import canonical_bytes

from iltero.assurance.run.explain import plural, stage_word
from iltero.cloud.models.run_close import RunCloseNotStated, RunCloseResponse
from iltero.cloud.runs.close import close_request, close_run
from iltero.cloud.runs.identity_call import with_job_identity
from iltero.cloud.transport import Transport
from iltero.commands._params import CONFIG, FORMAT, Format, validated
from iltero.commands._shown import shown
from iltero.commands.platform._server import api_url
from iltero.commands.platform.close_gaps import owed_by, print_stage_gaps
from iltero.config.link import require_link
from iltero.config.schema import validate_environment_name
from iltero.config.sources import loaded_config
from iltero.core.console import print_info, print_json, print_styled
from iltero.core.exit_codes import ExitCode
from iltero.core.fs import atomic_write_private, ensure_output_dir

# Why a check the run required never got an accepted result, in words.
REASONS: Final = {
    "stage_not_run": "the run never reached its stage",
    "results_not_evaluated": "every result accepted for it says it was not evaluated",
    "scanner_not_run": "no result for it arrived",
}
# Why the server accepted no copy of a document, as a sentence about the document and its stage.
MISSING: Final = {
    "refused": "The {document} of the {stage} stage was sent, and the server refused every copy.",
    "not_received": "The server kept no copy of the {document} of the {stage} stage that it could tie to the unit.",
}
# A document required of a unit, in words.
DOCUMENTS: Final = {
    # The document that maps each deployed resource to its cloud identity.
    "resource_identities": "resource identities document",
    # The manifest of a build pushed for several platforms, which lists one image per platform.
    "image_index": "image index",
    # A runtime check's list of the resources its reading named that matched no unit.
    "unresolved_resources": "list of unresolved resources",
}
# What the CLI says when the server closed the run and will state nothing of what it never received.
_NOT_STATED: Final = "Run {run_id} is closed. The server does not state what it never received for this run."
# The file ``--out`` keeps the server's answer in.
CLOSE_FILE: Final = "close.json"

_ENVIRONMENT = typer.Option(
    "--environment",
    help="The environment of the run: the one a stack or an image is deployed to, or the one a runtime check read.",
    show_default=False,
    callback=validated(validate_environment_name, "--environment"),
)
_APPLICATION = typer.Option(
    "--application",
    help="The name of the application, for a build run or an image deploy run.",
    show_default=False,
)
_RUNTIME_CHECK = typer.Option(
    "--runtime-check",
    help="Close the run of `iltero iac runtime check` for the stack in --environment. Without this option, the "
    "command closes the run that deploys the stack.",
)
_OUT = typer.Option("--out", help="Keep the server's answer in this folder, as close.json.")


def close_command(
    environment: Annotated[str | None, _ENVIRONMENT] = None,
    application: Annotated[str | None, _APPLICATION] = None,
    config: Annotated[Path | None, CONFIG] = None,
    out: Annotated[Path | None, _OUT] = None,
    runtime_check: Annotated[bool, _RUNTIME_CHECK] = False,
    output_format: Annotated[Format, FORMAT] = Format.TEXT,
) -> None:
    """Close a tracked run, which is a run the server opened, and list what each unit lacks.

    Run it as the last job of the pipeline. After `iltero iac runtime check`, add --runtime-check.
    A runtime check's run is also closed after a failed check, but not while a record has no answer.

    The list holds each required assertion with no accepted result at a stage, and each required document never
    accepted. It also holds each stage the server accepted no record for, with what the server refused or could not
    check.

    With --format json, print the server's answer as one JSON object, as close.json keeps it.
    """
    link = require_link(loaded_config(config), "closing a run")
    stack_id = link.stack_id
    # The CLI creates the folder before it asks the server, so a folder it cannot write to stops the command first.
    out_dir = ensure_output_dir(out.expanduser().resolve(strict=False)) if out is not None else None
    request = close_request(
        stack_id=stack_id, environment=environment, application=application, runtime_check=runtime_check
    )
    url = api_url(link)
    with Transport(url, os.environ, sleep=time.sleep) as transport:
        answer, _ = with_job_identity(
            os.environ, url, lambda job: close_run(transport, job.token, request), sleep=time.sleep
        )
    if isinstance(answer, RunCloseNotStated):
        # Nothing is written to --out: the server stated nothing, and asking again gives the same answer.
        raise typer.Exit(int(shown(ExitCode.RECORD_NOT_SAVED, lambda: _print_not_stated(answer, output_format))))
    # The server has closed the run by now. The CLI prints the answer before it writes the file, and writes the file
    # even when stdout closed meanwhile.
    document = answer.model_dump(mode="json", by_alias=True)
    show = (lambda: print_json(document)) if output_format is Format.JSON else (lambda: _print_answer(answer))
    code = shown(ExitCode.OK, show)
    if out_dir is not None:
        atomic_write_private(out_dir / CLOSE_FILE, canonical_bytes(document), durable=True)
    raise typer.Exit(int(code))


def _print_answer(answer: RunCloseResponse) -> None:
    """What the server's answer says, unit by unit."""
    print_info(f"Run {answer.run_id} closed at {answer.closed_at}.")
    assertions = plural(answer.not_evaluated_count, "required assertion", "required assertions")
    print_info(f"{assertions} never got an accepted result. An assertion required at two stages counts once for each.")
    documents = plural(answer.missing_documents_count, "required document was", "required documents were")
    print_info(f"{documents} never accepted.")
    gaps = plural(answer.stage_gaps_count, "stage", "stages")
    print_info(f"The server accepted no record for {gaps} of the run's units.")
    for unit in answer.units:
        print_styled(
            f"{owed_by(unit.unit)}: {plural(unit.not_evaluated_count, 'assertion', 'assertions')} not evaluated, "
            f"{plural(unit.missing_documents_count, 'document', 'documents')} not accepted, "
            f"{plural(unit.stage_gaps_count, 'stage', 'stages')} with no record.",
            indent=2,
        )
    if answer.not_evaluated:
        print_info("Required assertions that never got an accepted result:")
    for owner, checks in groupby(answer.not_evaluated, key=lambda check: check.unit):
        print_styled(f"{owed_by(owner)}:", indent=2)
        for check in checks:
            why = REASONS[check.reason]
            line = f"{check.assertion.id} {check.assertion.version}, {stage_word(check.stage)} stage: {why}."
            print_styled(f"{line} Stored result {check.event_id}.", indent=4)
    unlisted = answer.not_evaluated_count - len(answer.not_evaluated)
    if unlisted:
        print_styled(f"{unlisted} more are not listed here. The server shows them all in the run's detail.", indent=2)
    if answer.missing_documents:
        print_info("Required documents that were never accepted:")
    for owner, items in groupby(answer.missing_documents, key=lambda item: item.unit):
        print_styled(f"{owed_by(owner)}:", indent=2)
        for item in items:
            print_styled(
                MISSING[item.reason].format(document=DOCUMENTS[item.document], stage=stage_word(item.stage)), indent=4
            )
    print_stage_gaps(answer)


def _print_not_stated(answer: RunCloseNotStated, output_format: Format) -> None:
    """Say the run is closed and the server states nothing of it: in words, or as the server's own answer."""
    if output_format is Format.JSON:
        print_json(answer.model_dump(mode="json", by_alias=True))
    else:
        print_info(_NOT_STATED.format(run_id=answer.run_id))
