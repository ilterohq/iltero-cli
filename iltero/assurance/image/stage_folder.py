"""The large folders a stage creates for its scans. Each is removed as soon as it is no longer needed.

A database takes several gigabytes, and so can a copy of an image, so a runner with a small disk cannot hold them all.
"""

from __future__ import annotations

import os
import shutil
import stat
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

from iltero.core.exceptions import EvaluatorError, IlteroError, IntegrityError, RecordNotSavedError
from iltero.core.fs import is_link

_PRIVATE_FOLDER = 0o700


@contextmanager
def removed_after(*folders: Path) -> Iterator[None]:
    """Remove ``folders`` when the block ends, however it ends.

    The failure that ended the block is the one to report, so one while removing a folder is raised only when nothing
    else failed.
    """
    try:
        yield
    except BaseException:
        for folder in folders:
            with suppress(IlteroError):
                remove(folder)
        raise
    for folder in folders:
        remove(folder)


def remove(folder: Path) -> None:
    """Remove a folder of the stage's own, read-only or not. A folder that is not there is no error. A link in its
    place is refused, so nothing outside the stage is changed."""
    try:
        try:
            top = os.lstat(folder)
        except FileNotFoundError:
            return
        if is_link(top) or not stat.S_ISDIR(top.st_mode):
            raise IntegrityError(f"{folder} is no longer the folder the stage created, so the CLI does not remove it.")
        _open_to_the_owner(folder)
        shutil.rmtree(folder)
    except OSError as exc:
        raise EvaluatorError(f"The CLI cannot remove the stage's folder {folder}: {exc.strerror}.") from exc


def _open_to_the_owner(folder: Path) -> None:
    """Let the owner read and change ``folder`` and every folder below it, so that it can be removed. A folder is opened
    before it is listed, because a scanner can leave one that even its owner cannot read. Links are not followed."""
    waiting = [folder]
    while waiting:
        level = waiting.pop()
        os.chmod(level, _PRIVATE_FOLDER)
        with os.scandir(level) as entries:
            waiting += [Path(entry.path) for entry in entries if entry.is_dir(follow_symlinks=False)]


@contextmanager
def written_only_for_scans(what_failed: str) -> Iterator[None]:
    """Report a file that cannot be written in the block as exit 4, not as a record that was not saved (exit 7). What
    the block writes is for the scanners only, so nothing of the record is lost. ``what_failed`` starts the message."""
    try:
        yield
    except RecordNotSavedError as exc:
        raise EvaluatorError(f"{what_failed}: {exc.message}") from exc
