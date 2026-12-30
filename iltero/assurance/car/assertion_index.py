"""A stage's index of the rules it compiled, read from the bytes whose digest the record cites."""

from __future__ import annotations

from iltero_schemas.canonical import digest
from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.adapters._io import check_shape
from iltero.assurance.car.loaded_record import Problem, Record, read_cited
from iltero.assurance.evaluation.compile import CompiledIndex
from iltero.core.exceptions import InvalidInputError
from iltero.core.strict_json import strict_loads


def cited_index(record: Record, stage: Stage) -> CompiledIndex | Problem:
    """The stage's index of what it compiled, read from the very bytes whose digest the record cites.

    The index is found by its digest, like the events file: a record package keeps the same files under its own names.
    Anything else is the problem with it.
    """
    entry = record.car.stages[stage]
    ref = next((ref for ref in record.car.evidence_refs if ref.digest == entry.assertions.digest), None)
    data = None if ref is None else read_cited(record, ref.path)
    if ref is None or data is None or digest(data) != entry.assertions.digest:
        return Problem(entry.assertions.index, f"is not the {stage.value} assertion index the record cites")
    try:
        document = strict_loads(data)
        check_shape(document, ref.path)
        return CompiledIndex.model_validate(document)
    except (ValueError, RecursionError, InvalidInputError):
        return Problem(ref.path, f"is not a {stage.value} assertion index this version can read")
