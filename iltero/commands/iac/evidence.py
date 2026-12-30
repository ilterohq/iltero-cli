"""``iltero evidence collect``: keep a scanner's report as evidence, read against the plan it scanned.

Nothing is evaluated. ``iltero iac check --stage plan --scanner NAME
--scanner-report REPORT`` reads a report the same way, inside a run that has
assertions for it to decide.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.file_names import check_file_names
from iltero.assurance.iac.run.collect import collect as collect_evidence
from iltero.assurance.iac.run.scanners import reader_of, tools_at
from iltero.assurance.iac.tools import project_tool
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.explain import plural
from iltero.commands._params import root_options
from iltero.commands.iac import options
from iltero.config.load import load_found
from iltero.core.console import print_info, print_warning
from iltero.core.fs import resolve_out_dir, resolve_scratch_dir
from iltero.core.settings import IlteroSettings

_TOOL = typer.Argument(
    help=f"The scanner that wrote the report: {', '.join(tools_at(Stage.PLAN))}.", show_default=False
)
_REPORT = typer.Argument(help="The report file, as the scanner wrote it.", show_default=False, readable=False)
_PLAN = typer.Option(
    "--plan",
    help=f"The plan the scanner read, as JSON ({options.PLAN_JSON_COMMANDS}).",
    show_default=False,
    readable=False,
)
_OUT = typer.Option("--out", help="Folder to keep the plan, the report and its results under.", show_default=False)

app = typer.Typer(no_args_is_help=True, help="Keep a scanner's report as evidence, without evaluating it.")


@app.command("collect")
def collect(
    ctx: typer.Context,
    tool: Annotated[str, _TOOL],
    report: Annotated[Path, _REPORT],
    plan: Annotated[Path, _PLAN],
    out: Annotated[Path, _OUT],
) -> None:
    """Keep a scanner's report as evidence, with the results it holds about the resources of the plan."""
    root = root_options(ctx)
    settings = IlteroSettings()
    scratch_dir = resolve_scratch_dir(
        root.scratch_dir,
        settings.scratch_dir,
        workspace=Path.cwd(),
        allow_scratch_in_working_tree=root.allow_scratch_in_working_tree,
    )
    out_dir = resolve_out_dir(out, scratch_dir=scratch_dir)
    check_file_names({"--plan": plan, "the report": report})
    loaded = load_found(Path.cwd())
    policy = policy_from_config(loaded.config.redaction if loaded is not None else None)
    kept = collect_evidence(
        reader_of(tool, named_by="the scanner").tool,
        report,
        plan=plan,
        iac_tool=project_tool(loaded),
        policy=policy,
        out_dir=out_dir,
    )
    observations = kept.scan.observations
    print_info(
        f"{observations.tool} {observations.tool_version}: "
        f"read {plural(len(observations.results), 'result', 'results')}, "
        f"{kept.resolved} of them about a resource of the plan."
    )
    # A report whose results name no resource, such as Trivy's list of checks that passed, shows no plan either.
    if not any(result.scanner_address is not None for result in observations.results):
        print_warning("The report names no resource, so nothing in it shows that the scanner read this plan.")
    print_info(f"Kept the plan as {kept.plan}.")
    print_info(f"Kept the report as {out_dir / kept.scan.report.path}.")
    print_info(f"Wrote the results to {out_dir / kept.scan.observations_path}.")
    print_info(f"Wrote the manifest to {kept.manifest}.")
