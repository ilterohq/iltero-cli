"""Reading one applied identities document that the server served a runtime check.

An applied identities document says which cloud identifier each resource of one unit had after a tracked change was
applied. The run settings name one for each unit they serve, by the digest of the document's canonical JSON. A document
is used only when it has that digest, is strict, canonical JSON in the contract's form, and is about the unit the
settings name it for. A document names resources, so no message repeats anything from it.
"""

from __future__ import annotations

from typing import Final

from iltero_schemas.models.common.sent_documents import SentDocumentError, first_model_problem, read_sent_document
from iltero_schemas.models.iac.applied_identities import AppliedIdentities
from iltero_schemas.models.iac.resource_identities import ResourceIdentities
from iltero_schemas.models.iac.runtime_resolutions import READ_DOCUMENT_LIMITS
from pydantic import ValidationError

from iltero.core.exceptions import IntegrityError, InvalidInputError

# What the user does about a document the server served wrongly.
RUN_AGAIN: Final = "Run the check again. If it fails again, report it to whoever runs the server."


def read_applied_identities(data: bytes, entry: AppliedIdentities) -> ResourceIdentities:
    """The document in ``data``, once it has the digest ``entry`` names and is a usable document of its unit."""
    named = f"The applied identities document of unit {entry.unit}"
    limits = READ_DOCUMENT_LIMITS["resource_identities"]
    try:
        document = read_sent_document(data, size_bytes=len(data), named_digest=entry.digest, limits=limits)
    except SentDocumentError as exc:
        if exc.reason == "not_the_named_file":
            raise IntegrityError(f"{named} does not have the digest the run settings name. {RUN_AGAIN}") from None
        raise InvalidInputError(f"{named} cannot be used: {exc}. {RUN_AGAIN}") from None
    try:
        identities = ResourceIdentities.model_validate(document)
    except ValidationError as exc:
        # Only the place and kind of the problem: a problem's sentence could repeat a resource's name.
        problem = first_model_problem(exc)
        raise InvalidInputError(
            f"{named} is not in the form the contract requires (at {problem.where or 'the document'}: {problem.type}). "
            f"{RUN_AGAIN}"
        ) from None
    if identities.unit != entry.unit:
        raise IntegrityError(f"{named} is a document of another unit. {RUN_AGAIN}")
    return identities
