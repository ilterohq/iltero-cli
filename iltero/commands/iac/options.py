"""The options of the IaC commands, kept apart so each command module stays short."""

from __future__ import annotations

from collections.abc import Callable

import typer
from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.iac.run.post_verify_checks import DEFAULT_MINIMUM_INTERVAL_SECONDS
from iltero.assurance.iac.run.scanners import tools_at
from iltero.assurance.iac.tool import IacTool
from iltero.assurance.iac.tools import IAC_TOOLS
from iltero.commands._params import validated
from iltero.config.schema import validate_environment_name
from iltero.core.validation import validate_unit_name


def each_tool(command: Callable[[IacTool], str]) -> str:
    """The command of each IaC tool this build reads, for help text. The project's configuration picks one."""
    return "; ".join(command(tool) for tool in IAC_TOOLS.values())


# The IaC tools this build reads, by the names their users know, for help text.
TOOL_NAMES = " or ".join(tool.display_name for tool in IAC_TOOLS.values())
# The command of each tool that writes each file the IaC commands read, for help text.
APPLY_LOG_COMMANDS = each_tool(lambda tool: tool.apply_log_command)
PLAN_JSON_COMMANDS = each_tool(lambda tool: tool.plan_json_command)
REFRESH_PLAN_COMMANDS = each_tool(lambda tool: tool.refresh_plan_command)
SAVED_PLAN_COMMANDS = each_tool(lambda tool: tool.saved_plan_command)
SETUP_COMMANDS = each_tool(lambda tool: tool.setup_command)
STATE_JSON_COMMANDS = each_tool(lambda tool: tool.state_json_command)

STAGE = typer.Option(
    "--stage",
    help="The stage to evaluate: plan before you deploy, pre_deploy just before the apply, post_deploy after it, "
    "or post_verify after the resources are read back.",
    show_default=False,
)
OUT = typer.Option("--out", help="Folder to write the record under.", show_default=False)
UNIT = typer.Option(
    "--unit",
    help="A name for the part of your infrastructure this plan covers. Use it when several plans share --out.",
    callback=validated(validate_unit_name, "--unit"),
)
ENVIRONMENT = typer.Option(
    "--environment",
    help="The environment the change is deployed to. Required in a project linked to a server. Otherwise the "
    "default is the one the project's rules give the current branch.",
    callback=validated(validate_environment_name, "--environment"),
)
PLAN = typer.Option(
    "--plan",
    help=f"Plan, pre-deploy and post-deploy stages: the plan, as JSON ({PLAN_JSON_COMMANDS}). At pre-deploy, "
    "render it from the saved plan file that the job applies. At post-deploy, give the applied plan.",
    readable=False,
)
REPLAN = typer.Option(
    "--replan",
    help=f"Pre-deploy only: the plan that a later apply job makes again before it applies, as JSON "
    f"({PLAN_JSON_COMMANDS}). The CLI compares it with --plan and never keeps it. In a run that plans and applies in "
    "one job, the CLI reads it and sets it aside.",
    readable=False,
)
SAVED_PLAN = typer.Option(
    "--saved-plan",
    help=f"Plan, pre-deploy and post-deploy stages: the saved plan file ({SAVED_PLAN_COMMANDS}). The CLI records its "
    "digest, and later stages compare the file with it.",
    readable=False,
)
APPLY_LOG = typer.Option(
    "--apply-log", help=f"Post-deploy: the standard output of {APPLY_LOG_COMMANDS}.", readable=False
)
STATE = typer.Option(
    "--state",
    help=f"Post-deploy and post-verify: the state after the apply ({STATE_JSON_COMMANDS}). "
    "Post-verify reads it to check again what the plan stage postponed.",
    readable=False,
)
STATE_UNREADABLE = typer.Option(
    "--state-unreadable",
    help=f"Post-deploy, in place of --state: say that {TOOL_NAMES} could not read the state after the apply, or "
    "could not save it. "
    "The stage records the apply log alone, and fails because it could not run every required check.",
)
REFRESH_PLAN = typer.Option(
    "--refresh-plan",
    help=f"Post-verify: a reading of the deployed resources ({REFRESH_PLAN_COMMANDS}). Give two, in the order taken.",
    readable=False,
)
MINIMUM_INTERVAL_SECONDS = typer.Option(
    "--minimum-interval-seconds",
    help=f"Post-verify: the fewest seconds between the two readings (default {DEFAULT_MINIMUM_INTERVAL_SECONDS}).",
    show_default=False,
)
FAIL_ON_DIFFERENCE = typer.Option(
    "--fail-on-difference/--no-fail-on-difference",
    help="Post-verify, in a local run: whether the step fails when the drift check finds a difference (default: yes). "
    "Other failed checks always fail the step. The record keeps the failure either way.",
    show_default=False,
)
ASSERTIONS = typer.Option(
    "--assertions",
    help="In a local run only: an assertion file or folder. Repeatable. Default: the paths in the configuration.",
)
CUSTOM_POLICY = typer.Option(
    "--custom-policy",
    help="In a local run only: a folder of hand-written Rego policy with its own manifest.yaml. Repeatable.",
    readable=False,
)
SCANNER = typer.Option(
    "--scanner",
    help=f"In a local run only, at the plan stage: the scanner that wrote a --scanner-report, "
    f"{' or '.join(tools_at(Stage.PLAN))}. Give them in "
    "the same order as the reports. Repeatable.",
)
SCANNER_REPORT = typer.Option(
    "--scanner-report",
    help="In a local run only, at the plan stage: a scanner's report file. Give one --scanner for each report, in "
    "the same order. Repeatable.",
    readable=False,
)
SCANNER_CHECK_MAPPING = typer.Option(
    "--scanner-check-mapping",
    help=(
        "In a local run only, at the plan stage: your project's own scanner check mapping, which says which "
        "scanner checks decide your own assertions."
    ),
    readable=False,
)
REQUIRE_SCANNER = typer.Option(
    "--require-scanner",
    help=f"In a local run only, at the plan stage: a scanner whose report must be present, "
    f"{' or '.join(tools_at(Stage.PLAN))}. A missing report "
    "leaves a coverage gap. Repeatable.",
)
LOCAL_EXCEPTIONS = typer.Option(
    "--local-exceptions",
    help="In a local run only, at the plan stage: your project's own exceptions file. When your source code "
    "suppresses a scanner result, the "
    "record names the exception that covers it, if one does.",
    readable=False,
)
ADVISORY = typer.Option(
    "--advisory",
    help="In a local run only, at the plan stage: do not fail the step on a failed or undecided check. Configuration "
    "cannot set it.",
)
LOCAL = typer.Option(
    "--local",
    help="In a project linked to a server, check a plan on this machine, or in a CI job a pull request started. "
    "The record is a local record and cannot be uploaded.",
)
KEEP_SCRATCH = typer.Option("--keep-scratch", help="Keep this command's scratch files for inspection.")
UPLOAD = typer.Option("--upload", help="After the stage, send its results and the record to the run's server.")
STORE = typer.Option(
    "--store",
    help="After the stage, keep the record and every file it cites in the storage the server names for the run. "
    "The CLI uses the pipeline's own cloud credentials.",
)
