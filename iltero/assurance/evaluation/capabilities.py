"""The evaluator's allowlist, placed where a process can be given it by path."""

from __future__ import annotations

from pathlib import Path

from iltero_schemas.canonical import digest
from iltero_schemas.opa import CAPABILITIES, CAPABILITIES_DIGEST

from iltero.core.exceptions import IntegrityError
from iltero.core.fs import atomic_write_private

CAPABILITIES_FILE = "capabilities.json"


def write_capabilities(directory: Path) -> Path:
    """Write the allowlist into ``directory`` (private) after checking its digest is the one the contract names."""
    if digest(CAPABILITIES) != CAPABILITIES_DIGEST:
        raise IntegrityError(
            "The list of functions the evaluator may call, from iltero-schemas, does not match its recorded digest."
        )
    path = directory / CAPABILITIES_FILE
    atomic_write_private(path, CAPABILITIES, durable=False)
    return path
