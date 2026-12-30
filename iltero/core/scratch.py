"""Each run of a command gets its own private folder under the scratch directory.

The CLI removes the folder when the run ends.
"""

from __future__ import annotations

import os
import shutil
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from iltero.core.exceptions import RecordNotSavedError, UsageError
from iltero.core.fs import secure_mkdir
from iltero.core.validation import validate_unit_name

# The folder under the scratch directory that holds one folder per invocation.
_RUNS = "runs"


@contextmanager
def scratch_run(scratch_dir: Path, label: str, *, keep: bool = False) -> Iterator[Path]:
    """A private directory for one invocation, removed when it ends unless ``keep``.

    Scratch is never evidence: it holds what a run needs while it works (an
    unpacked bundle, an evaluator's input files) and is named for this
    invocation alone, so two runs over the same inputs never share one.
    """
    scratch = scratch_dir / _RUNS / f"{validate_unit_name(label, field='scratch')}-{uuid4().hex}"
    secure_mkdir(scratch, base=scratch_dir)
    try:
        yield scratch
    finally:
        if not keep:
            purge_run(scratch_dir, scratch.name)


def purge_run(scratch_dir: Path, run_id: str) -> None:
    """Remove ``<scratch_dir>/runs/<run_id>`` and nothing else.

    ``run_id`` must be a single path component. Only scratch files are ever
    deleted; output directories are never touched.
    """
    if not run_id or run_id in {".", ".."} or run_id != Path(run_id).name:
        raise UsageError("The run id must be a single folder name.")
    runs = scratch_dir.resolve(strict=False) / _RUNS
    target = scratch_dir / _RUNS / run_id
    if not target.exists():
        return
    if stat.S_ISLNK(os.lstat(target).st_mode) or target.resolve().parent != runs:
        raise RecordNotSavedError(
            f"The CLI will not delete {target}, because it is not a run folder under the scratch folder."
        )
    shutil.rmtree(target)
