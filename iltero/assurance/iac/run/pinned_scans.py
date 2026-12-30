"""Running an installed pinned scanner on the plan a stage checked, and keeping the report it writes.

Just before each scanner starts, the CLI checks the scanner in the cache against the pin again, so a copy changed after
the stage's first check is never run. The CLI reads the plan file again and checks that its bytes are the ones the
stage hashed, so the scanner reads exactly the plan the record names.

The contract pins how the CLI runs each scanner over a plan: its arguments, its whole environment, the files the CLI
writes for it, and the folder it starts in. Each path in that run names a role, and the CLI fills each one. The plan
goes in a copy, alone in its folder. The scanner starts in a new empty folder, never in the source tree, with new empty
home, temporary and cache folders. It inherits no environment variable. This way, nothing in the project or the job
changes which checks run. The record names the digest of the pinned run (its configuration digest).

Each scanner runs under a time limit, a memory limit where the platform can apply one, and a cap on its report. A
failure message never shows the scanner's own error output, because that output can quote the plan.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Final

from iltero_schemas.canonical import digest
from iltero_schemas.models.common.scanners import OutboundNetwork
from iltero_schemas.models.iac.scanner_check_mapping import InputKind
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.scanners import IAC_SCANNER_RUNS, SCANNER_PIN, ScannerRun

from iltero.assurance.scanners.pinned import InstalledScanner
from iltero.assurance.scanners.pinned.filling import fill_scanner_run
from iltero.assurance.scanners.pinned.pinned_run import RunLimits, run_pinned
from iltero.assurance.scanners.pinned.run_details import NO_RUN_DETAILS, run_details
from iltero.assurance.scanners.pinned.run_values import private_folder, run_values
from iltero.assurance.scanners.pinned.scanner import pinned_name
from iltero.core.exceptions import EvaluatorError, IntegrityError
from iltero.core.fs import atomic_write_private, read_capped, secure_mkdir

# How long one scanner may run on a plan, how much memory it may use where the platform can limit it, and the largest
# report it may write.
PLAN_SCAN_LIMITS: Final = RunLimits(
    timeout_seconds=900.0, memory_bytes=4 * 1024 * 1024 * 1024, max_stdout_bytes=32 * 1024 * 1024
)
# The name a scanner's report is kept under in the working folder.
REPORT_FILE = "{tool}-report.json"
# The folder of the stage's scratch folder each scanner runs in, one folder per scanner.
SCANS_FOLDER = "pinned-scans"
# The largest plan file the CLI reads again for the scanners: above the largest plan any IaC tool's reader accepts.
MAX_PLAN_FILE_BYTES = 64 * 1024 * 1024
# What a report says of a scanner the CLI ran that could still reach the network.
NETWORK_NOT_BLOCKED: Final[OutboundNetwork] = "not_blocked"
# The input kind of the pinned runs this module fills: a plan.
PLAN_INPUT: Final[InputKind] = "plan"
# The role of the copy of the plan, and the role of the Windows system folder, which the CLI reads from SYSTEMROOT.
INPUT_FILE: Final = "input_file"
SYSTEM_ROOT_FOLDER: Final = "system_root_folder"
SYSTEM_ROOT_VARIABLE: Final = "SYSTEMROOT"
# The folder that holds the plan copy, alone, and the copy's name.
INPUT_FOLDER: Final = "input"
PLAN_COPY: Final = "plan.json"


@dataclass(frozen=True)
class CliScan:
    """A report a pinned scanner wrote on the plan, and the scanner that wrote it."""

    scanner: InstalledScanner
    report: Path


def pinned_plan_run(tool: str) -> ScannerRun:
    """The contract's pinned run of ``tool`` over a plan. A tool with none stops the stage (exit 4)."""
    run_of = IAC_SCANNER_RUNS.get(tool, {}).get(PLAN_INPUT)
    if run_of is None:
        raise EvaluatorError(f"The installed iltero-schemas package defines no pinned run of {tool} over a plan.")
    return run_of


def plan_run_values(
    scanner: InstalledScanner, run_of: ScannerRun, plan: bytes, work: Path, windows: bool
) -> dict[str, str]:
    """A value for each role ``run_of`` names. The plan goes in a copy, alone in its folder, and the Windows system
    folder comes from SYSTEMROOT. ``run_values`` fills every other role, as it does for every pinned run."""

    def plan_copy() -> str:
        copy = private_folder(work, INPUT_FOLDER) / PLAN_COPY
        atomic_write_private(copy, plan, durable=False)
        return str(copy)

    return run_values(scanner, run_of, work, windows, {INPUT_FILE: plan_copy, SYSTEM_ROOT_FOLDER: _system_root_folder})


def _system_root_folder() -> str:
    """The Windows system folder, from SYSTEMROOT. It must be an absolute path that adds nothing to the search path."""
    value = os.environ.get(SYSTEM_ROOT_VARIABLE, "")
    if not PureWindowsPath(value).is_absolute() or ";" in value:
        raise EvaluatorError(f"{SYSTEM_ROOT_VARIABLE} must name the Windows system folder as an absolute path.")
    return value


def scan_plan(scanner: InstalledScanner, plan: bytes, work: Path) -> Path:
    """Run ``scanner`` on ``plan`` with its pinned run, in the new private folder ``work``; return the path of the
    report it wrote.

    A run the CLI cannot fill, or a scanner that cannot start, runs too long, writes too much, is stopped by a signal,
    exits with a code that does not mean it ran, or writes something other than JSON, stops the stage (exit 4). A
    program whose digest changed stops it with exit 9.
    """
    windows = sys.platform == "win32"
    run_of = pinned_plan_run(scanner.tool)
    values = plan_run_values(scanner, run_of, plan, work, windows)
    try:
        # No IaC run declares an optional environment variable, so none is passed on.
        filled = fill_scanner_run(run_of, values, windows, f"the {scanner.tool} run over a plan", optional={})
    except ValueError as exc:
        raise EvaluatorError(
            f"The CLI cannot prepare the pinned run of {scanner.tool}: {str(exc).rstrip('.')}."
        ) from exc
    finished = run_pinned(scanner, filled, PLAN_SCAN_LIMITS)
    name = pinned_name(scanner)
    if finished.returncode not in scanner.exit_codes_when_ran:
        raise EvaluatorError(f"{name} failed with exit code {finished.returncode}.")
    try:
        json.loads(finished.stdout)
    except ValueError as exc:
        raise EvaluatorError(f"{name} wrote a report that is not JSON.") from exc
    report = work / REPORT_FILE.format(tool=scanner.tool)
    atomic_write_private(report, finished.stdout, durable=True)
    return report


def scan_plan_with_each(
    tools: Iterable[str],
    installed: Callable[[str], InstalledScanner],
    *,
    plan_file: Path,
    plan_digest: str,
    scratch: Path,
) -> tuple[CliScan, ...]:
    """Run each of ``tools`` on the plan file, each in its own folder under ``scratch``.

    ``installed`` finds a scanner in the cache and checks it against the pin. It is called just before that scanner
    starts. ``plan_digest`` is the digest of the plan file's bytes as the stage read them. A file whose bytes have
    changed since then stops the stage with exit 9.
    """
    tools = list(tools)
    if not tools:
        return ()
    plan = read_capped(plan_file, MAX_PLAN_FILE_BYTES)
    if digest(plan) != plan_digest:
        raise IntegrityError(f"{plan_file} changed after the stage read it.")
    scans: list[CliScan] = []
    for tool in tools:
        scanner = installed(tool)
        work = scratch / SCANS_FOLDER / scanner.tool
        secure_mkdir(work, base=scratch)
        scans.append(CliScan(scanner, scan_plan(scanner, plan, work)))
    return tuple(scans)


def refuse_unlike_the_pin(scanner: InstalledScanner, observations: ScannerObservations) -> None:
    """Refuse the report of a pinned scanner that names another version than the pinned one, or says the scanner
    could not parse the plan (exit 4). Refuse a scanner whose digest the pin does not give for its platform (exit 9).

    The CLI gave the scanner the plan itself, so a parsing error means the scanner did not read it, never a pass.
    """
    name = pinned_name(scanner)
    if observations.tool_version != scanner.version:
        raise EvaluatorError(f"{name} wrote a report that names version {observations.tool_version}.")
    if observations.tool_parsing_errors:
        errors = observations.tool_parsing_errors
        raise EvaluatorError(f"{name} could not parse the plan. Its report counts {errors} files it could not parse.")
    if scanner.digest not in SCANNER_PIN.digests(scanner.tool, scanner.platform, scanner.python_version):
        raise IntegrityError(f"The scanner pin lists no digest that matches {name} for {scanner.platform}.")


def run_configuration_digest(scanner: InstalledScanner | None) -> str | None:
    """The configuration digest of the pinned run the CLI ran ``scanner`` with over a plan. Null for a report the
    pipeline gave, because the CLI does not know how the pipeline ran its scanner."""
    return None if scanner is None else pinned_plan_run(scanner.tool).configuration_digest


def what_ran(scanner: InstalledScanner | None) -> dict[str, str | None]:
    """What a kept report names of the scanner that wrote it. All null for a report the pipeline gave.

    The CLI does not stop a scanner from reaching the network, so the report says the network was not blocked.
    """
    if scanner is None:
        return dict(NO_RUN_DETAILS)
    return run_details(scanner, pinned_plan_run(scanner.tool).configuration_digest, NETWORK_NOT_BLOCKED)
