"""Putting a folder into a cache in one step, so a job that is stopped halfway, or two jobs at once, never leave a
half-built folder where a finished one is expected.

A folder is built under a private, uniquely named staging folder beside its final place, then renamed into place.
Renaming a folder is one step on the same filesystem. If another job put a folder there first, this job's copy is
removed and the caller checks the one already there. No lock is taken, so a job that dies leaves no lock behind: at
most a staging folder, which no reader ever looks at.

The cache folder is ``ILTERO_CACHE_DIR``, or ``~/.iltero/cache`` when that is not set. It is never inside the git
repository the command runs in.
"""

from __future__ import annotations

import os
import shutil
import stat
import sys
import tempfile
from pathlib import Path

from iltero.core.exceptions import IntegrityError, RecordNotSavedError, UsageError
from iltero.core.fs import default_cache_dir, is_link, profile_root, secure_mkdir

# The start of a staging folder's name. A reader looks only at final names, which never start with it.
STAGING_PREFIX = ".staging-"


def staging_folder(final: Path, *, base: Path) -> Path:
    """A new private folder beside ``final``, under ``base``, to build ``final`` in."""
    secure_mkdir(final.parent, base=base)
    try:
        return Path(tempfile.mkdtemp(prefix=STAGING_PREFIX, dir=final.parent))
    except OSError as exc:
        raise RecordNotSavedError(
            f"The CLI cannot create a temporary folder in {final.parent}: {exc.strerror}."
        ) from exc


def publish(staging: Path, final: Path) -> bool:
    """Rename ``staging`` to ``final``. ``False`` when another job's folder is already there, which is then kept and
    this job's copy removed."""
    try:
        os.rename(staging, final)
    except OSError as exc:
        discard(staging)
        try:
            there = os.lstat(final)
        except OSError:
            raise RecordNotSavedError(f"The CLI cannot put {final.name} in the cache: {exc.strerror}.") from exc
        # What is there is checked by the caller. A link is never followed: it would point the cache elsewhere.
        if is_link(there) or not stat.S_ISDIR(there.st_mode):
            raise IntegrityError(f"The cache entry {final} is not a plain folder. Remove it by hand.") from exc
        return False
    return True


def discard(staging: Path) -> None:
    """Remove a staging folder and everything in it. A staging folder is this job's own, so nothing else is lost."""
    shutil.rmtree(staging, ignore_errors=True)


def chosen_cache_dir(configured: Path | None, *, repository: Path | None) -> Path:
    """The cache folder (the setting, else the default) as an absolute path. Nothing is created or read.

    The folders above the cache are resolved, so a link there is followed. The cache folder itself is not: a link
    there is refused where the cache is used. A cache inside ``repository``, the git repository the command runs in,
    is refused, because the repository's own files could then change what the CLI runs. The comparison ignores case
    on macOS and Windows, whose file systems usually do too.
    """
    absolute = Path(os.path.abspath((configured or default_cache_dir()).expanduser()))
    chosen = absolute.parent.resolve(strict=False) / absolute.name
    if repository is not None and is_inside(chosen, repository.resolve(strict=False)):
        raise UsageError(
            f"The cache folder {chosen} is inside the git repository at {repository}. Set ILTERO_CACHE_DIR to a "
            "folder outside it."
        )
    if sys.platform == "win32":
        profile = profile_root()
        if not is_inside(chosen, profile):
            raise UsageError(f"The cache folder must be under the user profile ({profile}), to get its permissions.")
    return chosen


def is_inside(path: Path, folder: Path) -> bool:
    """Whether ``path`` is ``folder`` or is under it. Case is ignored on macOS and Windows."""
    if sys.platform in ("darwin", "win32"):
        return Path(str(path).casefold()).is_relative_to(Path(str(folder).casefold()))
    return path.is_relative_to(folder)


def create_cache_dir(cache_dir: Path, *, explicit: bool) -> None:
    """Create ``cache_dir``, as :func:`chosen_cache_dir` gave it, with every new level private.

    A link at ``cache_dir`` means something changed the cache, so it is refused with exit 9. ``explicit`` says the
    folder was set, so only its parent must exist. The default one is created under the user's profile.
    """
    try:
        found = os.lstat(cache_dir)
    except FileNotFoundError:
        found = None
    except OSError as exc:
        raise IntegrityError(f"The CLI cannot read the cache folder {cache_dir}: {exc.strerror}.") from exc
    if found is not None and is_link(found):
        raise IntegrityError(f"The cache folder {cache_dir} is a link. Find out what made it one, then remove it.")
    base = cache_dir.parent if explicit else profile_root()
    if not base.is_dir():
        raise UsageError(f"The folder that holds the cache folder does not exist: {base}.")
    secure_mkdir(cache_dir, base=base)
