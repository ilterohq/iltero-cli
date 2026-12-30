"""The resources a runtime check read, and why none of them belongs to a unit.

A check run on a developer's machine has no applied identities document: no tracked change told it which deployed
resource belongs to which unit. So every resource the kept reading names resolves to no unit, and the reason is always
that no applied identities were served. The contract's own index and resolution functions give that answer, over no
documents.

The list comes from the kept, redacted reading. It leaves out four kinds of finding. These are resources whose name
redaction hid, resources only checks without a mapping saw, findings the reader could not read, and findings about a
whole account or region.
"""

from __future__ import annotations

from dataclasses import replace

from iltero_schemas.canonical import CANONICALIZATION, canonical_bytes
from iltero_schemas.categories.common.shipped import SHIPPED_CATEGORY_TABLE
from iltero_schemas.models.iac.identity_resolution import (
    AppliedIndex,
    NotResolved,
    ReadIdentity,
    index_applied_documents,
    read_identity_named,
    resolve_in_index,
)
from iltero_schemas.models.iac.unresolved_resources import UnresolvedResource, UnresolvedResources
from pydantic import ValidationError

from iltero.assurance.car.build import EvidenceEntry
from iltero.assurance.iac.runtime.check.reading import KeptReading
from iltero.assurance.run.stage import JSON_MEDIA_TYPE, StageFiles
from iltero.core.exceptions import EvaluatorError, contract_problems
from iltero.core.fs import atomic_write_private, ensure_output_dir

# The file name is the same in every run, so a reader finds it without a name taken from the report.
UNRESOLVED_RESOURCES_FILE = "unresolved-resources.json"


def unresolved_resources_of(reading: KeptReading, run_id: str) -> UnresolvedResources:
    """The document of the resources ``reading`` names, each with the reason it resolves to no unit.

    ``run_id`` is the id of the run the check belongs to. The caller gives it, because the contract's samples carry a
    run id that the CLI's own rule for a local run does not produce.
    """
    try:
        return UnresolvedResources(
            apiVersion="iltero.com/v1",
            kind="UnresolvedResources",
            run=run_id,
            read_at=None if reading.contract_reading is None else reading.contract_reading.read_at,
            reading_digest=reading.report_digest,
            resources=_resources_of(reading),
        )
    except ValidationError as exc:
        # The contract's reader has already checked every resource, so only a defect of the CLI, such as a malformed
        # run id, can get here. The message does not blame the report.
        raise EvaluatorError(
            f"The document of unresolved resources does not meet the contract: {contract_problems(exc).rstrip('.')}."
        ) from None


def _resources_of(reading: KeptReading) -> list[UnresolvedResource]:
    """Each resource the reading names, in the order the reading gives them (sorted, each once)."""
    contract = reading.contract_reading
    if contract is None or not reading.resource_arns:
        return []
    read_at = contract.read_at
    if read_at is None:
        raise EvaluatorError("A kept report names resources but gives no time for its findings.")
    index = index_applied_documents([], SHIPPED_CATEGORY_TABLE)
    named = (read_identity_named(contract.covers.provider, arn) for arn in reading.resource_arns)
    return [
        UnresolvedResource(identity=identity, resolution=_no_unit_for(identity, index, read_at)) for identity in named
    ]


def keep_unresolved_resources(files: StageFiles, reading: KeptReading, run_id: str) -> EvidenceEntry:
    """Write the document of the unresolved resources in the stage's folder, and return its register line.

    The file has a fixed name, and the line names it by the stage and the file name.
    """
    document = unresolved_resources_of(reading, run_id)
    data = canonical_bytes(document.model_dump(mode="json", by_alias=True))
    path = ensure_output_dir(files.layout.stage_dir(files.stage)) / UNRESOLVED_RESOURCES_FILE
    atomic_write_private(path, data, durable=True)
    return replace(files.own_entry(path, JSON_MEDIA_TYPE), canonicalization=CANONICALIZATION)


def _no_unit_for(identity: ReadIdentity, index: AppliedIndex, read_at: str) -> NotResolved:
    """What the contract says of ``identity`` against an index of no documents: it resolves to no unit."""
    resolution = resolve_in_index(identity, index, read_at)
    if not isinstance(resolution, NotResolved):
        raise EvaluatorError("a resource resolved to a unit although the run was served no applied identities")
    return resolution
