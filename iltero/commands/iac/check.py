"""``iltero iac check``: evaluate a stage's inputs against the assertions and write the record under ``--out``.

The pre-deploy and post-deploy stages extend the plan stage's record. In a project linked to a server, the stage
runs in the run the server finds or opens for the job, and is held to its run settings. The exit code is the stage's
verdict.
"""

from __future__ import annotations

import os
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.opa import EVALUATOR_MEMORY_BYTES, EVALUATOR_TIMEOUT_SECONDS

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.change_types.protocol import check_stage
from iltero.assurance.evaluation.evaluator import Sandbox
from iltero.assurance.file_names import check_file_names
from iltero.assurance.iac.change_type import IacChange
from iltero.assurance.iac.options import IacOptions
from iltero.assurance.iac.run.apply_job import ApplyJobPaths
from iltero.assurance.iac.run.replan import refuse_replan_outside_pre_deploy
from iltero.assurance.iac.run.scanners import paired_reports, reader_of
from iltero.assurance.iac.tools import project_tool
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.request import AssureRequest
from iltero.cloud.artifacts.store import UPLOAD_SKIPPED, storage_for, store_stage, upload_may_follow
from iltero.cloud.iac.session import StageOutOfScope, run_session
from iltero.cloud.submit import upload as submit
from iltero.commands._check_output import CheckOutput
from iltero.commands._params import CONFIG, FORMAT, Format, root_options
from iltero.commands.iac import options
from iltero.config.link import link_of, refuse_server_use, warn_of_a_missing_link
from iltero.config.sources import loaded_config, local_exceptions_path, scanner_check_mapping_path
from iltero.config.units import check_unit
from iltero.core.console import print_warning
from iltero.core.exit_codes import ExitCode, highest
from iltero.core.fs import resolve_out_dir, resolve_scratch_dir
from iltero.core.scratch import scratch_run
from iltero.core.settings import IlteroSettings
from iltero.core.validation import DEFAULT_UNIT


class StageChoice(StrEnum):
    PLAN = "plan"
    PRE_DEPLOY = "pre_deploy"
    POST_DEPLOY = "post_deploy"
    POST_VERIFY = "post_verify"


# The contract's name for each stage the command offers.
_STAGES = {choice: Stage(choice.value) for choice in StageChoice}

app = typer.Typer(
    no_args_is_help=True, help="Check an infrastructure-as-code (IaC) change and record it, one stage at a time."
)


@app.command("check")
def check(
    ctx: typer.Context,
    stage: Annotated[StageChoice, options.STAGE],
    out: Annotated[Path, options.OUT],
    plan: Annotated[Path | None, options.PLAN] = None,
    saved_plan: Annotated[Path | None, options.SAVED_PLAN] = None,
    replan: Annotated[Path | None, options.REPLAN] = None,
    apply_log: Annotated[Path | None, options.APPLY_LOG] = None,
    state: Annotated[Path | None, options.STATE] = None,
    state_unreadable: Annotated[bool, options.STATE_UNREADABLE] = False,
    refresh_plan: Annotated[list[Path] | None, options.REFRESH_PLAN] = None,
    minimum_interval_seconds: Annotated[int | None, options.MINIMUM_INTERVAL_SECONDS] = None,
    fail_on_difference: Annotated[bool | None, options.FAIL_ON_DIFFERENCE] = None,
    unit: Annotated[str, options.UNIT] = DEFAULT_UNIT,
    environment: Annotated[str | None, options.ENVIRONMENT] = None,
    config: Annotated[Path | None, CONFIG] = None,
    assertions: Annotated[list[Path] | None, options.ASSERTIONS] = None,
    custom_policies: Annotated[list[Path] | None, options.CUSTOM_POLICY] = None,
    scanner: Annotated[list[str] | None, options.SCANNER] = None,
    scanner_report: Annotated[list[Path] | None, options.SCANNER_REPORT] = None,
    scanner_check_mapping: Annotated[Path | None, options.SCANNER_CHECK_MAPPING] = None,
    require_scanner: Annotated[list[str] | None, options.REQUIRE_SCANNER] = None,
    local_exceptions: Annotated[Path | None, options.LOCAL_EXCEPTIONS] = None,
    advisory: Annotated[bool, options.ADVISORY] = False,
    local: Annotated[bool, options.LOCAL] = False,
    keep_scratch: Annotated[bool, options.KEEP_SCRATCH] = False,
    upload: Annotated[bool, options.UPLOAD] = False,
    store: Annotated[bool, options.STORE] = False,
    output_format: Annotated[Format, FORMAT] = Format.TEXT,
) -> None:
    """Check one stage of an IaC change against the assertions and write the record under --out.

    Run the plan stage first. The later stages add to its record.

    The exit code gives the stage's verdict, or a failure that ranks higher, such as a failed upload. With --advisory
    at the plan stage, a failed or undecided check exits 0.
    """
    root = root_options(ctx)
    settings = IlteroSettings()
    scratch_dir = resolve_scratch_dir(
        root.scratch_dir,
        settings.scratch_dir,
        workspace=Path.cwd(),
        allow_scratch_in_working_tree=root.allow_scratch_in_working_tree,
    )
    out_dir = resolve_out_dir(out, scratch_dir=scratch_dir)
    # The server's signing keys file. It is read or downloaded only if something a server signed is checked.
    signing_keys_source = SigningKeysSource(settings.signing_keys_file, option_offered=False, config_file=config)
    signing_keys_source.keep_apart_from(out_dir)
    output = CheckOutput(output_format, signing_keys_source)
    # The project's configuration is read before a tracked run spends the job's identity token.
    project = loaded_config(config)
    check_unit(project, unit)
    # A project that names no IaC tool checks no IaC change, so it is refused before the server is asked anything.
    tool = project_tool(project)
    link = link_of(project)
    check_file_names(
        {
            "--plan": plan,
            "--saved-plan": saved_plan,
            "--replan": replan,
            "--apply-log": apply_log,
            "the project's scanner check mapping": scanner_check_mapping_path(scanner_check_mapping, project),
            "the project's exceptions file": local_exceptions_path(local_exceptions, project),
            **{f"--scanner-report {index + 1}": path for index, path in enumerate(scanner_report or [])},
        }
    )
    refuse_replan_outside_pre_deploy(_STAGES[stage], replan)
    scans = paired_reports(scanner or [], scanner_report or [])
    required = tuple(reader_of(name, named_by="--require-scanner").tool for name in require_scanner or [])
    refuse_server_use(
        project,
        {
            "--upload": upload,
            "--store": store,
            "the pre-deploy stage": stage is StageChoice.PRE_DEPLOY,
        },
    )
    warn_of_a_missing_link(project, settings.api_url)
    session = run_session(
        os.environ,
        stage=_STAGES[stage],
        layout=OutLayout(out_dir, unit),
        link=link,
        environment=environment,
        api_url=settings.api_url,
        refused={
            "--assertions": assertions,
            "--custom-policy": custom_policies,
            "--scanner/--scanner-report": scans,
            "--scanner-check-mapping": scanner_check_mapping,
            "--require-scanner": required,
            "--local-exceptions": local_exceptions,
            "--advisory": advisory,
            # The server's pinned checks fail the step; only a local run may waive one.
            "--fail-on-difference/--no-fail-on-difference": fail_on_difference is not None,
        },
        advisory=advisory,
        local=local,
        upload=upload,
        store=store,
        apply_job=ApplyJobPaths(tool, plan, saved_plan, replan),
        signing_keys_source=signing_keys_source,
    )
    if isinstance(session, StageOutOfScope):
        # The record and the server agree the run leaves this stage out. Nothing is checked, written, stored or
        # uploaded.
        raise typer.Exit(int(output.out_of_scope(session, store=store, upload=upload)))
    if session.server is not None:
        joined = "opened" if session.server.opened else "joined"
        output.info(f"This stage {joined} run {session.server.run_id} on the server.")
    if session.warning is not None:
        print_warning(session.warning)
    if store:
        # A store the CLI cannot use stops the command before the stage runs.
        storage_for(session.require_server().artifact_store)
    with scratch_run(scratch_dir, stage.value, keep=keep_scratch) as scratch:
        request = AssureRequest(
            out_dir=out_dir,
            unit=unit,
            environment=environment,
            config=project,
            assertions=assertions or [],
            custom_policies=custom_policies or [],
            scans=scans,
            advisory=advisory,
            scratch=scratch,
            scratch_dir=scratch_dir,
            opa_path=settings.opa_path,
            sandbox=Sandbox(timeout_seconds=EVALUATOR_TIMEOUT_SECONDS, memory_bytes=EVALUATOR_MEMORY_BYTES),
            origin=session.origin,
            signing_keys_source=signing_keys_source,
        )
        iac = IacOptions(
            tool=tool,
            plan=plan,
            saved_plan=saved_plan,
            apply_log=apply_log,
            state=state,
            state_unreadable=state_unreadable,
            refresh_plans=tuple(refresh_plan or ()),
            minimum_interval_seconds=minimum_interval_seconds,
            fail_on_difference=fail_on_difference,
            scanner_check_mapping=scanner_check_mapping,
            scanners_required_by_option=required,
            local_exceptions=local_exceptions,
            cache_dir=settings.cache_dir,
            apply_job=session.apply_job,
        )
        outcome = check_stage(IacChange(), _STAGES[stage], request, iac)

    code = output.stage_result(outcome, out_dir)
    stored = ExitCode.OK
    if store:
        server = session.require_server()
        stored = output.step(
            "store", store_stage(server.artifact_store, out_dir=out_dir, unit=unit, run_id=server.run_id)
        )
        code = highest([code, stored])
    if upload and not upload_may_follow(stored):
        output.skipped("upload", UPLOAD_SKIPPED)
    elif upload:
        sent = submit(session.require_server(), os.environ, out_dir=out_dir, unit=unit, stage=_STAGES[stage])
        code = highest([code, output.step("upload", sent)])
    raise typer.Exit(int(output.finish(code)))
