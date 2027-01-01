"""Entry point: the Typer application and the one place an error becomes an exit code."""

from __future__ import annotations

import sys
import traceback
from pathlib import Path
from typing import Annotated

import typer

from iltero.commands import (
    assertions,
    audit,
    doctor,
    environment,
    evaluator,
    init,
    keys,
    record,
    scanners,
    storage,
    units,
)
from iltero.commands import config as config_command
from iltero.commands._params import RootOptions
from iltero.commands.iac import check as iac
from iltero.commands.iac import evidence, identity, state
from iltero.commands.iac import runtime as iac_runtime
from iltero.commands.image import check as image
from iltero.commands.platform import run as platform_run
from iltero.core.console import (
    clean_log_text,
    print_error,
    print_error_detail,
    print_info,
    replace_what_stdout_cannot_show,
    set_no_color,
    silence_stderr,
)
from iltero.core.exceptions import IlteroError, sanitize_error_message
from iltero.core.exit_codes import ExitCode
from iltero.core.logging import configure_logging
from iltero.version import __version__

# Length of the sanitised traceback shown under --debug.
_TRACEBACK_MAX = 5000
# Conventional exit for an operator interrupt; outside the table and never recorded.
_INTERRUPTED = 130

app = typer.Typer(
    name="iltero",
    help="Check infrastructure and container image changes, record the results and verify the records.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
)
app.add_typer(
    assertions.app,
    name="assertions",
    help="Validate, digest and compile assertion files, the rules that checks evaluate.",
)
# The run commands need the server, but they sit at the top level so they stay short to type.
app.add_typer(platform_run.app, name="run", help="Close a tracked run, which is a run the server opened.")
app.add_typer(
    record.app,
    name="record",
    help="Package, verify and report on Change Assurance Records, which say what was checked.",
)
app.add_typer(audit.app, name="audit", help="Check the documents an auditor receives from the server.")
app.add_typer(environment.app, name="environment", help="Find the environment for the current git branch or tag.")
# The identity group's help names the IaC tool, so it comes from the group itself.
app.add_typer(identity.app, name="identity")
app.add_typer(
    config_command.app,
    name="config",
    help="Show the project's configuration file and whether the project is linked to a server.",
)
# The state group's help names the IaC tool, so it comes from the group itself.
app.add_typer(state.app, name="state")
app.add_typer(storage.app, name="storage")
app.add_typer(keys.app, name="keys")
app.add_typer(
    units.app, name="units", help="List the project's units, the parts it deploys separately, in deploy order."
)
# The iac, image and evidence groups keep their help with the group itself.
iac.app.add_typer(iac_runtime.app, name="runtime")
app.add_typer(iac.app, name="iac")
app.add_typer(image.app, name="image")
app.add_typer(evidence.app, name="evidence")
app.add_typer(evaluator.app, name="evaluator")
app.add_typer(scanners.app, name="scanners")
app.command("doctor")(doctor.doctor)
app.command("init")(init.init)

_debug = False


def _version(value: bool) -> None:
    if value:
        print_info(f"iltero {__version__}")
        raise typer.Exit()


_VERSION = typer.Option("--version", callback=_version, is_eager=True, help="Show the version and exit.")
_DEBUG = typer.Option("--debug", envvar="ILTERO_DEBUG", help="Write debug logs to standard error.")
_NO_COLOR = typer.Option("--no-color", envvar="ILTERO_NO_COLOR", help="Print output without color.")
_SCRATCH_DIR = typer.Option("--scratch-dir", help="Folder for scratch (temporary) files (default: ~/.iltero/scratch).")
_ALLOW_SCRATCH_IN_WORKING_TREE = typer.Option(
    "--allow-scratch-in-working-tree", help="Allow the scratch folder to be inside the repository's working tree."
)


@app.callback()
def main(
    ctx: typer.Context,
    version: Annotated[bool, _VERSION] = False,
    debug: Annotated[bool, _DEBUG] = False,
    no_color: Annotated[bool, _NO_COLOR] = False,
    scratch_dir: Annotated[Path | None, _SCRATCH_DIR] = None,
    allow_scratch_in_working_tree: Annotated[bool, _ALLOW_SCRATCH_IN_WORKING_TREE] = False,
) -> None:
    """Assurance for infrastructure changes."""
    global _debug
    _debug = debug
    ctx.obj = RootOptions(scratch_dir=scratch_dir, allow_scratch_in_working_tree=allow_scratch_in_working_tree)
    set_no_color(no_color)
    configure_logging(debug, clean_log_text)


def _report(lines: list[str]) -> None:
    """Best-effort diagnostics: a closed stderr must not change the exit code."""
    try:
        first, *details = lines
        print_error(first)
        for line in details:
            print_error_detail(line)
    except OSError:
        silence_stderr()


def _run() -> int:
    """Run the application and return the exit code; no exception escapes.

    Typer handles usage errors (exit 2) and interrupts (exit 130) itself and
    re-raises everything else, which is mapped here.
    """
    replace_what_stdout_cannot_show()
    try:
        app()
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else int(ExitCode.EVALUATOR_ERROR)
    except IlteroError as exc:
        _report([exc.message, *exc.next_steps])
        return int(exc.code)
    except KeyboardInterrupt:
        _report(["The command was interrupted."])
        return _INTERRUPTED
    except BaseException as exc:
        # The error's text can quote a value it was given, so only its type is shown unless --debug is on.
        lines = [f"An unexpected error happened ({type(exc).__name__}). Run the command again with --debug to see why."]
        if _debug:
            lines.append(sanitize_error_message(f"{type(exc).__name__}: {exc}"))
            trace = sanitize_error_message(traceback.format_exc(), max_length=_TRACEBACK_MAX)
            lines.extend(trace.splitlines())
        _report(lines)
        return int(ExitCode.EVALUATOR_ERROR)
    return int(ExitCode.OK)


def cli_main() -> None:
    """Console-script entry point."""
    sys.exit(_run())


if __name__ == "__main__":
    cli_main()
