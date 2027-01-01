"""Which unit each resource of a runtime check's reading belongs to, in a run the server opened.

The server gives the run one applied identities document for each unit that has one. Such a document ties the cloud
identifiers of the resources a change applied to their addresses in the unit. The contract's index resolves every
resource of the reading against all the documents at once, so a resource is tied to at most one unit. The index keeps no
document, so each one is read again, alone, when its unit is checked.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field

from iltero_schemas.categories.common.shipped import SHIPPED_CATEGORY_TABLE
from iltero_schemas.models.iac.applied_identities import AppliedIdentities
from iltero_schemas.models.iac.identity_resolution import (
    AppliedDocument,
    AppliedIndex,
    MatchedByIdentifier,
    index_applied_documents,
    read_identity_named,
    resolve_in_index,
)
from iltero_schemas.models.iac.runtime_resolution_files import RuntimeResolutionEntry
from iltero_schemas.models.iac.unresolved_resources import UnresolvedResource

from iltero.assurance.iac.runtime.check.documents import RUN_AGAIN, read_applied_identities
from iltero.core.exceptions import EvaluatorError, IntegrityError


@dataclass(frozen=True)
class ResolvedReading:
    """The resources of a reading, split by the unit they belong to. ``unresolved`` holds those that belong to none."""

    by_unit: Mapping[str, list[RuntimeResolutionEntry]] = field(repr=False)
    unresolved: list[UnresolvedResource] = field(repr=False)


def applied_document(entry: AppliedIdentities, documents: Mapping[str, bytes]) -> AppliedDocument:
    """The document the server gave under ``entry``, checked against the entry and read."""
    data = documents.get(entry.digest)
    if data is None:
        raise IntegrityError(f"The server gave no applied identities document for unit {entry.unit}. {RUN_AGAIN}")
    return AppliedDocument(entry, read_applied_identities(data, entry))


def index_documents(entries: Sequence[AppliedIdentities], documents: Mapping[str, bytes]) -> AppliedIndex:
    """The contract's index over every document of the run. One document is held at a time."""

    def parsed() -> Iterator[AppliedDocument]:
        for entry in entries:
            yield applied_document(entry, documents)

    return index_applied_documents(parsed(), SHIPPED_CATEGORY_TABLE)


def resolve_reading(
    provider: str, resource_names: Sequence[str], read_at: str | None, index: AppliedIndex
) -> ResolvedReading:
    """Resolve each resource the reading names, once, against ``index``."""
    by_unit: dict[str, list[RuntimeResolutionEntry]] = {}
    unresolved: list[UnresolvedResource] = []
    if not resource_names:
        return ResolvedReading(by_unit, unresolved)
    if read_at is None:
        raise EvaluatorError("A kept report names resources but gives no time for its findings.")
    for name in resource_names:
        identity = read_identity_named(provider, name)
        resolution = resolve_in_index(identity, index, read_at)
        if isinstance(resolution, MatchedByIdentifier):
            by_unit.setdefault(resolution.unit, []).append(
                RuntimeResolutionEntry(identity=identity, tool=resolution.tool, address=resolution.address)
            )
        else:
            unresolved.append(UnresolvedResource(identity=identity, resolution=resolution))
    return ResolvedReading(by_unit, unresolved)
