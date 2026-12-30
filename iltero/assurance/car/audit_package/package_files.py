"""Writing the two documents of an audit package to ``--out``.

The files go in a folder named by the day the check was made, in UTC, so each day's check keeps its own. The CLI never
replaces a file. It looks for both files before it reads the package, and refuses again when it writes.
"""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from iltero.assurance.car.audit_package.period import PackageOutputs
from iltero.core.exceptions import RecordNotSavedError
from iltero.core.fs import create_new, ensure_output_dir, is_link, resolve_out_dir

# The names of the two files. Tooling that reads them can rely on both. The files of an unsigned package carry the
# word, so they are never taken for the files of a signed one.
POPULATION_FILE: Final = "population.csv"
PERIOD_REPORT_FILE: Final = "period-report.json"
UNSIGNED_POPULATION_FILE: Final = "unsigned-population.csv"
UNSIGNED_PERIOD_REPORT_FILE: Final = "unsigned-period-report.json"
# The files are private to their owner, as every file the CLI writes.
_FILE_MODE: Final = 0o600
_DAY_FORMAT: Final = "%Y-%m-%d"
_TIME_FORMAT: Final = "%Y-%m-%dT%H:%M:%SZ"


@dataclass(frozen=True)
class OutputFolder:
    """The folder the two files go in, and the UTC day it is named by."""

    path: Path
    day: str
    unsigned: bool

    @property
    def population_file(self) -> str:
        return UNSIGNED_POPULATION_FILE if self.unsigned else POPULATION_FILE

    @property
    def period_report_file(self) -> str:
        return UNSIGNED_PERIOD_REPORT_FILE if self.unsigned else PERIOD_REPORT_FILE


@dataclass(frozen=True)
class WrittenFile:
    """A file that was written, and the sha256 digest of its bytes as hexadecimal."""

    path: Path
    sha256: str


@dataclass(frozen=True)
class OutputsWritten:
    """What writing the two files did: the files written, in order, and why the rest was not, when it was not."""

    files: tuple[WrittenFile, ...]
    refusal: str | None = None


def utc_now() -> datetime:
    """The time it is now, in UTC. The command takes it once: it is the time of the check and names the day's folder."""
    return datetime.now(UTC)


def day_of(instant: datetime) -> str:
    """The UTC day of ``instant`` as ``YYYY-MM-DD``."""
    return instant.astimezone(UTC).strftime(_DAY_FORMAT)


def time_text(instant: datetime) -> str:
    """``instant`` in UTC, to the second, as the contract writes times."""
    return instant.astimezone(UTC).strftime(_TIME_FORMAT)


def plan_outputs(out: Path, *, scratch_dir: Path, checked_at: datetime, unsigned: bool) -> OutputFolder:
    """The folder under ``out`` that the files of the day of ``checked_at`` go in.

    It refuses an ``out`` that overlaps the scratch folder, a dated folder that is a link or is not a folder, and a
    day whose folder already holds either file, so nothing is read before it is known that the files can be written.
    It does not look at the folders above the dated one. Writing refuses a link anywhere on the way.
    """
    day = day_of(checked_at)
    folder = resolve_out_dir(out, scratch_dir=scratch_dir) / day
    try:
        status = os.lstat(folder)
    except FileNotFoundError:
        return OutputFolder(folder, day, unsigned)
    except OSError as exc:
        raise RecordNotSavedError(f"The CLI cannot look at {folder}: {exc.strerror}.") from exc
    if is_link(status) or not stat.S_ISDIR(status.st_mode):
        raise RecordNotSavedError(f"The CLI refuses to write to {folder}, because it is a link or is not a folder.")
    planned = OutputFolder(folder, day, unsigned)
    held = [name for name in (planned.population_file, planned.period_report_file) if os.path.lexists(folder / name)]
    if held:
        them = "the file" if len(held) == 1 else "the files"
        raise RecordNotSavedError(
            f"The folder {folder} already holds {' and '.join(held)}. The CLI never replaces a file. "
            f"Move {them} away, or give a new folder with --out."
        )
    return OutputFolder(folder, day, unsigned)


def _refusal(message: str, written: list[WrittenFile], names: list[str], failed: Path | None) -> str:
    """The sentences that say what a failed write left behind: each file is written, there after its own failed write,
    or not written. ``failed`` is the file whose write failed, or ``None`` when no write had begun."""
    sentences = [message.rstrip(". ") + "."]
    done = [file.path.name for file in written]
    sentences += [f"The CLI wrote {name}." for name in done]
    there = failed.name if failed is not None and os.path.lexists(failed) else None
    if there is not None:
        sentences.append(
            f"The file {there} exists after the failed write. It may be incomplete, or another check may have "
            "written it. Check it before you use it."
        )
    sentences += [f"The CLI did not write {name}." for name in names if name not in done and name != there]
    return " ".join(sentences)


def write_outputs(folder: OutputFolder, outputs: PackageOutputs) -> OutputsWritten:
    """Write the two files to ``folder``, the population table first. A file that is there is not replaced.

    When a write fails, the files already written stay and the result says so, so no refusal leaves one file without
    saying it. A file that is there after a failed write is said to be there.
    """
    documents = (
        (folder.population_file, outputs.population_csv),
        (folder.period_report_file, outputs.period_report_json),
    )
    names = [name for name, _ in documents]
    written: list[WrittenFile] = []
    path: Path | None = None
    try:
        ensure_output_dir(folder.path)
        for name, data in documents:
            path = folder.path / name
            create_new(path, data, mode=_FILE_MODE)
            written.append(WrittenFile(path, hashlib.sha256(data).hexdigest()))
    except RecordNotSavedError as exc:
        return OutputsWritten(tuple(written), _refusal(exc.message, written, names, path))
    return OutputsWritten(tuple(written))
