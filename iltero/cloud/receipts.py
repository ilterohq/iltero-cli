"""Keeping the server's answers to uploads on disk, one file per answer."""

from __future__ import annotations

from pathlib import Path
from typing import Final

from iltero_schemas.canonical.common.encoding import canonical_bytes
from pydantic import BaseModel

from iltero.core.fs import atomic_write_private, ensure_output_dir

# Where a stage keeps the server's answers to its uploads, one file per answer, under the stage's directory.
RECEIPTS_DIR: Final = "uploads"


def keep_answer(receipts: Path, route_name: str, answer: BaseModel, submission_id: str) -> None:
    """Write ``answer`` to the route ``route_name`` under ``receipts``, in a private file named by the upload."""
    document = {"route": route_name, **answer.model_dump(mode="json", by_alias=True)}
    atomic_write_private(ensure_output_dir(receipts) / f"{submission_id}.json", canonical_bytes(document), durable=True)
