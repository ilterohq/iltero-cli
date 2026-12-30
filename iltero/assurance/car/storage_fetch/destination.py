"""The folder the fetched files are written to. It must be new or empty, and the CLI never deletes anything in it."""

from __future__ import annotations

import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from iltero.core.exceptions import RecordNotSavedError, UsageError
from iltero.core.fs import create_new, ensure_output_dir, is_link, secure_mkdir
from iltero.core.long_paths import long_path, without_long_prefix

_FILE_MODE = 0o600


def check_new_or_empty(out: Path, *, shown: Path | None = None) -> None:
    """Refuse ``out`` when it is there and is not an empty folder. ``shown`` is the name a message gives it."""
    named = out if shown is None else shown
    try:
        st = os.lstat(out)
        if is_link(st) or not stat.S_ISDIR(st.st_mode):
            raise UsageError(f"--out {named} is a link or is not a folder. Give a new folder with --out.")
        with os.scandir(out) as entries:
            if next(entries, None) is not None:
                raise UsageError(f"--out {named} is not empty. Give a new folder with --out.")
    except FileNotFoundError:
        return
    except OSError as exc:
        raise RecordNotSavedError(f"The CLI cannot read the --out folder {named}: {exc.strerror}.") from exc


@dataclass(frozen=True)
class Destination:
    """The created output folder."""

    folder: Path

    @classmethod
    def create(cls, out: Path, *, platform: str = sys.platform) -> Destination:
        """Create ``out``, a resolved path, or take it as it is when it is still an empty folder."""
        folder = long_path(out, platform=platform)
        check_new_or_empty(folder, shown=out)
        try:
            ensure_output_dir(folder, must_be_new=not os.path.lexists(folder))
        except (UsageError, RecordNotSavedError) as exc:
            raise type(exc)(without_long_prefix(exc.message)) from exc
        return cls(folder)

    def write(self, key: str, content: bytes) -> None:
        """Create the file at ``key`` below the folder. It appears whole or not at all, and replaces nothing."""
        target = self.folder.joinpath(*PurePosixPath(key).parts)
        try:
            secure_mkdir(target.parent, base=self.folder)
            create_new(target, content, mode=_FILE_MODE)
        except (UsageError, RecordNotSavedError) as exc:
            raise RecordNotSavedError(without_long_prefix(exc.message)) from exc
