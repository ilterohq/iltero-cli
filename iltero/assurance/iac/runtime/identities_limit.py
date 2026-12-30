"""The limit on the applied identities documents a runtime check is resolved against, checked before anything is read
that depends on them.

Three limits bound the documents together: their bytes, the resources they name and the characters of what is kept
of them. The record's register gives the bytes, and the contract checks them when it loads the record. The resources
and the characters are known only by reading each document. The CLI counts them with the contract's own functions
before it reads an evaluation file, so a record over a limit is refused before any evaluation is read, whoever wrote
the documents.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping

from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.iac.applied_identities import AppliedIdentities
from iltero_schemas.models.iac.applied_identities_count import (
    AppliedIdentitiesCount,
    applied_identities_count,
    applied_identities_count_problem,
)
from iltero_schemas.models.iac.resource_identities import ResourceIdentities
from iltero_schemas.models.iac.runtime_resolutions import length_refusal, parse_kept_document, register_size_of

from iltero.assurance.car.loaded_record import Record
from iltero.core.exceptions import IntegrityError


def _count_of(
    record: Record, entry: AppliedIdentities, identities: Mapping[str, bytes]
) -> AppliedIdentitiesCount | None:
    """The count of the document ``entry`` names, or None when the reader would leave it out of its tally: it is not
    given, has the wrong length, cannot be read or is of another unit. The reader reports each of those on its own. The
    parsed document is let go of when this returns, so only one is held at a time."""
    data = identities.get(entry.digest)
    size = register_size_of(record.car, entry.digest)
    if data is None or length_refusal(data, size) is not None:
        return None
    found = parse_kept_document(data, entry.digest, ResourceIdentities, "resource_identities", size)
    if not isinstance(found, ResourceIdentities) or found.unit != entry.unit:
        return None
    return applied_identities_count(found)


def _counted(
    record: Record, change: IacRuntimeCheck, identities: Mapping[str, bytes], numbers: list[int]
) -> Iterator[AppliedIdentitiesCount]:
    """The count of each applied identities document the contract's reader would count, in the record's order.
    ``numbers`` gets the position in the record's list of each document counted, so a refusal can name it."""
    for number, entry in enumerate(change.applied_identities):
        count = _count_of(record, entry, identities)
        if count is not None:
            numbers.append(number)
            yield count


def refuse_applied_identities_over_the_limit(record: Record, identities: Mapping[str, bytes]) -> None:
    """Raise ``IntegrityError`` when the record is a runtime check and the applied identities documents ``identities``
    holds, read in the record's order, bring the resources or the characters they name together past the most a runtime
    check is resolved against. It names the first document that does, with the contract's reason. The documents are
    counted one at a time and the count stops at that document. Any other record is not checked."""
    change = record.car.change
    if not isinstance(change, IacRuntimeCheck):
        return
    numbers: list[int] = []
    refusal = applied_identities_count_problem(_counted(record, change, identities, numbers))
    if refusal is None:
        return
    position, reason = refusal
    raise IntegrityError(
        f"{record.source}: change.applied_identities.{numbers[position]} {reason}. "
        "The CLI read no evaluation file and resolved nothing against the documents."
    )
