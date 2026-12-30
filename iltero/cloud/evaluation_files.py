"""A record whose evaluations are kept in files beside it cannot be uploaded by this CLI."""

from __future__ import annotations

from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.iac.runtime_record_rows import record_rows

from iltero.core.exceptions import RecordNotSavedError


def refuse_files_of_evaluations(car: CAR) -> None:
    """Refuse a record whose evaluations are kept in files beside it, before anything is sent: this CLI cannot send
    those files (exit 7)."""
    if record_rows(car) is not None:
        raise RecordNotSavedError(
            "A runtime check keeps its evaluations in files beside its record, and this CLI cannot send them. "
            "Nothing was sent."
        )
