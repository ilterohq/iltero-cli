"""``iltero iac runtime check``: check resources that are already deployed, from a scanner's report of them.

The check runs in CI, in a project linked to a server, in a run the server opens. It writes one record for each unit of
the stack under ``--out``, sends each with its files to the server, and waits for the server's answers. The exit code
covers both the checks and the upload.

Everything that needs no server is checked before the job's identity token is sent.
"""

from __future__ import annotations

import os
from pathlib import Path
from time import monotonic, sleep
from typing import Annotated

import typer
from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.iac.run.scanners import tools_at
from iltero.assurance.iac.runtime.check.project import prepare_out_folder, read_runtime_project
from iltero.assurance.iac.runtime.check.reading import check_report_file
from iltero.assurance.iac.runtime.check.tracked import prepared_runtime_check
from iltero.cloud.iac.runtime_inputs import tracked_inputs, units_left_out
from iltero.cloud.iac.runtime_session import open_runtime_run
from iltero.cloud.iac.runtime_upload import upload_runtime_check
from iltero.commands._params import CONFIG, FORMAT, Format, root_options, validated
from iltero.commands.iac import options
from iltero.commands.iac.runtime_output import RuntimeOutput
from iltero.config.link import require_link
from iltero.config.schema import validate_environment_name
from iltero.config.sources import loaded_config
from iltero.core.exceptions import UsageError
from iltero.core.exit_codes import ExitCode, highest
from iltero.core.fs import resolve_out_dir, resolve_scratch_dir
from iltero.core.scratch import scratch_run
from iltero.core.settings import IlteroSettings
from iltero.core.validation import validate_unit_name

app = typer.Typer(no_args_is_help=True, help="Check resources that are already deployed.")

_SCANNER = typer.Option(
    "--scanner",
    help=f"The scanner that read the deployed resources: {', '.join(tools_at(Stage.RUNTIME))}.",
    show_default=False,
)
_SCANNER_REPORT = typer.Option(
    "--scanner-report",
    help="The report the scanner wrote about the deployed resources. Give this or --scanner-wrote-no-report.",
    readable=False,
)
_NO_REPORT = typer.Option(
    "--scanner-wrote-no-report",
    help="In place of --scanner-report: say that the scanner finished and wrote no report. The command then never "
    "exits 0, because nothing shows what the scanner found.",
)
_ENVIRONMENT = typer.Option(
    "--environment",
    help="The environment the deployed resources are in.",
    show_default=False,
    callback=validated(validate_environment_name, "--environment"),
)
_OUT = typer.Option("--out", help="A new folder to write the records under, one for each unit.", show_default=False)
_OPENING_UNIT = typer.Option(
    "--opening-unit",
    help="A deployed unit to open the run with. The check still covers every unit the server knows. Default: the "
    "first unit of the units file in deploy order, or root.",
    show_default=False,
    callback=validated(validate_unit_name, "--opening-unit"),
)
_UPLOAD = typer.Option(
    "--upload",
    help="Send each unit's files and record to the run's server. Required, because a runtime check is recorded only "
    "in a run on the server.",
)


@app.command("check")
def check(
    ctx: typer.Context,
    scanner: Annotated[str, _SCANNER],
    environment: Annotated[str, _ENVIRONMENT],
    out: Annotated[Path, _OUT],
    scanner_report: Annotated[Path | None, _SCANNER_REPORT] = None,
    scanner_wrote_no_report: Annotated[bool, _NO_REPORT] = False,
    opening_unit: Annotated[str | None, _OPENING_UNIT] = None,
    upload: Annotated[bool, _UPLOAD] = False,
    config: Annotated[Path | None, CONFIG] = None,
    keep_scratch: Annotated[bool, options.KEEP_SCRATCH] = False,
    output_format: Annotated[Format, FORMAT] = Format.TEXT,
) -> None:
    """Check the deployed resources of a stack in one environment, from a scanner's report of them.

    Run it in a CI job, in a project linked to a server. It covers every unit of the stack that the server knows is
    current. It writes one record for each unit under --out, sends the records to the server and waits for the
    answers.

    Afterwards, close the run from a later job, also when a check failed:
    `iltero run close --runtime-check --environment <name>`. Do not close it while the output says that a record has
    no answer.

    The command exits 0 only when no check failed or stayed undecided, at least one unit had something to check, and
    the server accepted every record. "Accepted" means that the server took the record. It does not mean that the
    checks passed.
    """
    if (scanner_report is None) != scanner_wrote_no_report:
        raise UsageError("Give either --scanner-report or --scanner-wrote-no-report, and not both.")
    if not upload:
        raise UsageError(
            "A runtime check is recorded only in a run on the server, so it must be uploaded. Add --upload."
        )
    root = root_options(ctx)
    settings = IlteroSettings()
    scratch_dir = resolve_scratch_dir(
        root.scratch_dir,
        settings.scratch_dir,
        workspace=Path.cwd(),
        allow_scratch_in_working_tree=root.allow_scratch_in_working_tree,
    )
    out_dir = resolve_out_dir(out, scratch_dir=scratch_dir)
    signing_keys_source = SigningKeysSource(settings.signing_keys_file, option_offered=False, config_file=config)
    signing_keys_source.keep_apart_from(out_dir)
    project_config = loaded_config(config)
    link = require_link(project_config, "a runtime check")
    check_report_file(scanner, scanner_report)
    output = RuntimeOutput(output_format, signing_keys_source, out_dir, environment)
    with scratch_run(scratch_dir, "runtime", keep=keep_scratch) as scratch:
        project = read_runtime_project(project_config, scratch=scratch, opening_unit=opening_unit)
        prepare_out_folder(out_dir, (*project.units, project.opening_unit))
        run = open_runtime_run(
            os.environ,
            link=link,
            environment=environment,
            unit=project.opening_unit,
            api_url=settings.api_url,
            signing_keys_source=signing_keys_source,
        )
        run_id = run.first_unit_token.answer.run_id
        with output.said_if_it_ends_early(run_id) as ending:
            output.run_found(run_id, run.first_unit_token.answer.opened)
            output.warn(run.first_unit_token.warning)
            inputs = tracked_inputs(
                run,
                project,
                scanner=scanner,
                report=scanner_report,
                environment=environment,
                out_dir=out_dir,
                scratch=scratch,
                signing_keys_source=signing_keys_source,
            )
            with prepared_runtime_check(inputs) as prepared:
                ending.prepared, ending.sending = prepared, True
                sent = upload_runtime_check(
                    os.environ,
                    run,
                    prepared,
                    out_dir=out_dir,
                    on_answer=output.progress,
                    on_waiting=output.waiting,
                    clock=monotonic,
                    sleep=sleep,
                )
                # Printed before the folder's locks are released, so nothing that follows can lose the result.
                missing = ExitCode.RECORD_NOT_SAVED if prepared.units else ExitCode.OK
                code = highest([prepared.result.exit_code, sent.exit_code, missing])
                code = output.finish(
                    code,
                    prepared,
                    sent,
                    left_out=units_left_out(run, project),
                    scanner_wrote_no_report=scanner_wrote_no_report,
                )
    raise typer.Exit(int(code))
