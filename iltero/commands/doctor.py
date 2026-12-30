"""``iltero doctor``: is this machine ready to evaluate, and with what.

Exits ``0`` when an evaluation could run, ``9`` when the evaluator's digest
does not match the pin or a file of the installed ``iltero-schemas`` is not
what its own file list says, and ``4`` for anything else that stops an
evaluation.
"""

from __future__ import annotations

from typing import Annotated

import typer

from iltero.assurance.health import EvaluatorHealth, Health, collect, exit_code, not_ready_reasons
from iltero.commands._params import FORMAT, Format, root_options
from iltero.commands._shown import shown
from iltero.core.console import console, create_table, format_cell_value, print_error, print_json, print_warning
from iltero.core.settings import IlteroSettings


def _memory_limit(evaluator: EvaluatorHealth) -> str:
    """What a record will say a run ran under: the kind of limit, and whether this platform can hold it."""
    held = "enforced" if evaluator.memory_limit.enforceable else "not enforced on this platform"
    return f"{evaluator.memory_limit.kind} ({held})"


def _schemas(health: Health) -> str:
    """The installed iltero-schemas version and digest, or the problem that stops it being named."""
    contract = health.schemas
    if contract.problem is not None:
        return contract.problem
    return f"{contract.version} ({contract.digest or 'digest unknown'})"


def _render(health: Health) -> None:
    evaluator = health.evaluator
    rows = {
        "iltero": health.cli_version,
        "iltero-schemas": _schemas(health),
        "Operating system": f"{health.system} {health.machine}, Python {health.python}",
        "Filesystem hardening": health.filesystem_hardening,
        "Program isolation": health.program_isolation,
        "Scratch folder": health.scratch_dir,
        "Refuse untrusted programs": health.refuse_untrusted_programs,
        "git": health.git,
        "Pinned evaluator": f"{evaluator.pinned_version} ({evaluator.pinned_release}) sha256:{evaluator.pinned_sha256}",
        "Evaluator source": evaluator.source,
        "Evaluator path": evaluator.path,
        "Evaluator SHA-256": evaluator.sha256,
        "Evaluator digest verified": evaluator.verified,
        "Evaluator reported version": evaluator.reported_version,
        "Evaluator problem": evaluator.problem,
        "Evaluator memory limit": _memory_limit(evaluator),
    }
    table = create_table("Item", "Value")
    for item, value in rows.items():
        table.add_row(item, format_cell_value(value))
    console.print(table)
    for warning in health.warnings:
        print_warning(warning)


def doctor(ctx: typer.Context, output_format: Annotated[Format, FORMAT] = Format.TEXT) -> None:
    """Check that this machine is ready to run checks, and show what they would use.

    The command shows the evaluator, git, how this platform protects files and the configured folders. It does not
    hide any part of the paths.
    """
    options = root_options(ctx)
    settings = IlteroSettings()
    health = collect(
        scratch_dir=options.scratch_dir or settings.scratch_dir,
        opa_path=settings.opa_path,
    )
    code = exit_code(health)

    def show() -> None:
        if output_format is Format.JSON:
            print_json({**health.as_dict(), "ready": code == 0})
        else:
            _render(health)

    code = shown(code, show)
    for reason in not_ready_reasons(health):
        print_error(f"Not ready: {reason}")
    raise typer.Exit(int(code))
