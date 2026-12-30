"""Running a pinned scanner with a filled run, under time, memory and output limits.

The CLI writes the files the run names, some of them in the run's working folder. Then it starts the installed program
in that folder with exactly the run's environment. It checks the program's digest just before it starts. It reads the
scanner's standard output up to a cap. It reads the scanner's error output only to bound it. That output can quote the
scanner's input, so the CLI never shows it. What the exit code of a scan means is for the change type to decide.

Some runs write files too. A scan can write a second report in its working folder, which the CLI reads up to a cap. A
database run downloads or imports a vulnerability database. It must exit 0, and its folder must then hold exactly the
files the run lists.
"""

from __future__ import annotations

import errno
import functools
import logging
import os
import stat
import sys
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from iltero.assurance.scanners.pinned.filling import FilledScannerRun
from iltero.assurance.scanners.pinned.scanner import InstalledScanner, first_problems, pinned_name
from iltero.core.exceptions import EvaluatorError, InvalidInputError
from iltero.core.fs import atomic_write_private, is_link, open_ro
from iltero.core.process_isolation import isolation_available
from iltero.core.subprocess import run

logger = logging.getLogger(__name__)

# How much of a scanner's error output is read. It is never shown.
MAX_DIAGNOSTIC_BYTES = 1024 * 1024


class ScannerRunFailedError(EvaluatorError):
    """The scanner started but did not end by itself within its limits. A stage may go on without this one report, which
    it may not do for a scanner that could not start."""


class DatabaseRunFailedError(EvaluatorError):
    """The scanner started, but could not download or import its vulnerability database. No scan can run without it."""


@dataclass(frozen=True)
class RunLimits:
    """How long a scanner may run, how much memory it may use where the platform can limit it, and the largest
    standard output it may write."""

    timeout_seconds: float
    memory_bytes: int
    max_stdout_bytes: int


@dataclass(frozen=True, repr=False)
class FinishedRun:
    """How a scanner the CLI started ended, and its standard output. It never holds the scanner's error output."""

    returncode: int
    stdout: bytes


def run_pinned(scanner: InstalledScanner, filled: FilledScannerRun, limits: RunLimits) -> FinishedRun:
    """Run ``scanner`` with ``filled`` under ``limits`` and return how it ended.

    A scanner that writes more than the cap, runs too long or is stopped by a signal raises
    :class:`ScannerRunFailedError` (exit 4). A program whose digest changed stops the stage with exit 9. The CLI cannot
    block a scanner's network access, so it refuses a run that asks for that.
    """
    if filled.network == "blocked":
        raise EvaluatorError(
            f"The pinned run of {scanner.tool} requires blocked network access, which the CLI cannot do."
        )
    _warn_once_without_isolation()
    working_folder = Path(filled.working_folder)
    _write_run_files(filled.files)
    _write_run_files({str(working_folder / name): text for name, text in filled.working_folder_files.items()})
    completed = run(
        [str(scanner.program), *filled.arguments],
        env=filled.environment,
        cwd=working_folder,
        timeout_seconds=limits.timeout_seconds,
        mem_bytes=limits.memory_bytes,
        max_stdout=limits.max_stdout_bytes,
        max_stderr=MAX_DIAGNOSTIC_BYTES,
        expected_sha256=scanner.program_sha256,
    )
    name = pinned_name(scanner)
    if completed.overflowed:
        raise ScannerRunFailedError(f"{name} wrote more than {limits.max_stdout_bytes} bytes of output")
    if completed.timed_out:
        raise ScannerRunFailedError(f"{name} did not finish within {limits.timeout_seconds:.0f} seconds")
    if completed.signal is not None:
        raise ScannerRunFailedError(f"{name} was stopped by signal {completed.signal}")
    return FinishedRun(completed.returncode, completed.stdout)


@functools.cache
def _warn_once_without_isolation() -> None:
    """Say once per process that this Linux system cannot isolate the scanners. No other platform offers it."""
    if sys.platform.startswith("linux") and not isolation_available():
        logger.warning(
            "This system does not support program isolation, so the CLI runs the scanners without it. A newer Linux "
            "kernel or container runtime may support it."
        )


def _write_run_files(files: Mapping[str, str]) -> None:
    """Write each file the pinned run names, with the contents the run gives, before the scanner starts."""
    for path, contents in files.items():
        atomic_write_private(Path(path), contents.encode("utf-8"), durable=False)


def read_output_file(scanner: InstalledScanner, filled: FilledScannerRun, name: str, max_bytes: int) -> bytes | None:
    """The file ``name`` that the scanner wrote in its working folder, one of the run's ``output_files``.

    ``None`` when the scanner left no plain file there: the scan then gives no report. A file over ``max_bytes`` raises
    :class:`ScannerRunFailedError`. Call this only after a scan that exited 0 in a new working folder, so the file
    is never one an earlier scan left.
    """
    if name not in filled.output_files:
        raise ValueError(f"the run does not write a file named {name}")
    try:
        with open_ro(Path(filled.working_folder) / name) as handle:
            data = handle.read(max_bytes + 1)
    except InvalidInputError:
        return None
    if len(data) > max_bytes:
        raise ScannerRunFailedError(f"{pinned_name(scanner)} wrote more than {max_bytes} bytes in {name}")
    return data


def run_database(scanner: InstalledScanner, filled: FilledScannerRun, limits: RunLimits) -> None:
    """Run ``scanner`` to download or import a vulnerability database. Any ending but exit code 0 raises
    :class:`DatabaseRunFailedError`, which stops the stage (exit 4), and never :class:`ScannerRunFailedError`.

    The caller checks the folder with :func:`require_database_files` once every database run that fills it has ended.
    """
    try:
        finished = run_pinned(scanner, filled, limits)
    except ScannerRunFailedError as exc:
        raise DatabaseRunFailedError(exc.message) from exc
    if finished.returncode != 0:
        raise DatabaseRunFailedError(f"{pinned_name(scanner)} ended with exit code {finished.returncode}")


def require_database_files(scanner: InstalledScanner, folder: Path, expected: Collection[str]) -> None:
    """Refuse a database folder that does not hold exactly the plain files ``expected`` (exit 4).

    ``expected`` holds the ``database_files`` of every run that fills ``folder``, as paths in it separated by ``/``. A
    link, a missing file, any other file and a folder that holds none of the files are refused.
    """
    if not expected:
        raise ValueError("a database folder is checked against the files its database runs list")
    folders = {parent.as_posix() for name in expected for parent in PurePosixPath(name).parents} - {"."}
    try:
        found_files, found_folders, not_plain = _entries_below(folder)
    except OSError as exc:
        raise EvaluatorError(
            f"The CLI cannot read the vulnerability database of {pinned_name(scanner)}: {exc.strerror}."
        ) from exc
    problems = [
        *(f"{name} is not a plain file or folder" for name in sorted(not_plain)),
        *(f"{name} is missing" for name in sorted(set(expected) - found_files - not_plain)),
        *(f"{name} is not expected" for name in sorted((found_files - set(expected)) | (found_folders - folders))),
    ]
    if problems:
        raise EvaluatorError(
            f"The vulnerability database of {pinned_name(scanner)} does not hold the expected files: "
            f"{first_problems(problems)}."
        )


def _entries_below(folder: Path) -> tuple[set[str], set[str], set[str]]:
    """The plain files, the folders and everything else below ``folder``, by their paths in it. Links are not
    followed, and ``folder`` itself must be a plain folder."""
    top = os.lstat(folder)
    if is_link(top) or not stat.S_ISDIR(top.st_mode):
        raise NotADirectoryError(errno.ENOTDIR, "it is not a plain folder")
    files: set[str] = set()
    folders: set[str] = set()
    others: set[str] = set()
    waiting = [folder]
    while waiting:
        for path in sorted(waiting.pop().iterdir()):
            name = path.relative_to(folder).as_posix()
            st = os.lstat(path)
            if is_link(st):
                others.add(name)
            elif stat.S_ISDIR(st.st_mode):
                folders.add(name)
                waiting.append(path)
            else:
                (files if stat.S_ISREG(st.st_mode) else others).add(name)
    return files, folders, others
