"""Filling the roles of a pinned scanner run with folders and files the CLI creates.

The contract pins how the CLI runs each scanner: its arguments, its whole environment, the files the CLI writes for it
and the folder it starts in. Each path in that run names a role. The CLI fills the working, home, temporary and cache
folders with new, empty, private folders. It fills each file role with a file in the run's own files folder, under the
name the installed scanner gives it. A change type fills the roles that hold its input. The installed copy fills only
the roles that nothing else fills, so a scanner never chooses where it reads its input or where it starts.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Final

from iltero_schemas.scanners import ScannerRun

from iltero.assurance.scanners.pinned.scanner import InstalledScanner
from iltero.core.exceptions import EvaluatorError
from iltero.core.fs import secure_mkdir

# The roles of a pinned run that the CLI fills with a new, empty, private folder of their own.
NEW_FOLDERS: Final = ("working_folder", "home_folder", "temporary_folder", "cache_folder")
# The folder, inside each scanner's own folder, that holds the files the pinned run names, each under the name the
# scanner gives it.
RUN_FILES_FOLDER: Final = "files"


def run_values(
    scanner: InstalledScanner,
    run_of: ScannerRun,
    work: Path,
    windows: bool,
    given: Mapping[str, Callable[[], str]],
) -> dict[str, str]:
    """A value for each role ``run_of`` names, every folder and file created under ``work``.

    ``given`` fills the roles of the change type's input, such as the copy of a plan. Each one is called only when the
    run names its role. A role that neither the CLI, ``given`` nor the installed copy fills stops the stage (exit 4).
    """
    roles = run_of.placeholders(windows)
    twice = sorted(set(given) & {*NEW_FOLDERS, *run_of.files})
    if twice:
        raise EvaluatorError(f"the CLI would fill {twice[0]} twice in the pinned run of {scanner.tool}")
    cli_roles = {*given, *NEW_FOLDERS, *run_of.files}
    misplaced = sorted(set(scanner.run_values) & cli_roles | set(scanner.run_values) - roles)
    if misplaced:
        raise EvaluatorError(
            f"the installed {scanner.tool} gives a value the CLI must not take from it: {misplaced[0]}"
        )
    values: dict[str, str] = {}
    for role in sorted(roles):
        if role in scanner.run_values:
            values[role] = scanner.run_values[role]
        elif role in given:
            values[role] = given[role]()
        elif role in run_of.files:
            values[role] = str(private_folder(work, RUN_FILES_FOLDER) / _file_name(scanner, role))
        elif role in NEW_FOLDERS:
            values[role] = str(private_folder(work, role))
        else:
            raise EvaluatorError(f"the CLI has no value for {role} in the pinned run of {scanner.tool}")
    return values


def _file_name(scanner: InstalledScanner, role: str) -> str:
    """The name ``scanner`` gives the file of ``role``. It must give one, as one plain file name, so the file stays in
    the run's files folder and the scanner reads it as the type it expects."""
    name = scanner.run_file_names.get(role)
    if name is None:
        raise EvaluatorError(f"the installed {scanner.tool} names no file for {role} in its pinned run")
    if name in ("", ".", "..") or any(separator in name for separator in ("/", "\\")):
        raise EvaluatorError(f"{name!r} is not a plain file name for a file of the pinned run")
    return name


def private_folder(work: Path, name: str) -> Path:
    """The private folder ``name`` of ``work``, created if it is not there."""
    secure_mkdir(work / name, base=work)
    return work / name
