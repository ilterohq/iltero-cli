"""The resource identities document a post-verify stage kept, checked against the record before it is sent."""

from __future__ import annotations

from typing import Final

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.iac.resource_identities import ResourceIdentities

from iltero.assurance.car.change import iac_change
from iltero.assurance.run.layout import RESOURCE_IDENTITIES_FILE, OutLayout
from iltero.core.exceptions import IntegrityError
from iltero.core.fs import read_capped

# The largest resource identities document the CLI reads back to send.
_DOCUMENT_CAP: Final = 64 * 1024 * 1024


def identities_read_back(layout: OutLayout, car: CAR) -> ResourceIdentities:
    """The resource identities the post-verify stage kept, once the record's evidence list vouches for its bytes."""
    path = layout.stage_dir(Stage.POST_VERIFY) / RESOURCE_IDENTITIES_FILE
    data = read_capped(path, _DOCUMENT_CAP)
    listed = {ref.path: ref.digest for ref in car.evidence_refs}
    if listed.get(layout.relative(path)) != digest(data):
        raise IntegrityError(f"{path}: The record does not list this resource identities document with these bytes.")
    document = ResourceIdentities.model_validate_json(data)
    if canonical_bytes(document.model_dump(mode="json", by_alias=True)) != data:
        raise IntegrityError(
            f"{path}: The bytes of this file are not the standard form of the resource identities document in it, "
            f"so the CLI did not send it."
        )
    check = iac_change(car).drift_check
    read_from = document.sources.read_from, document.sources.state.digest
    if document.unit != car.unit or check is None or read_from != ("refresh_plan", check.second_reading_digest):
        raise IntegrityError(f"{path}: These are not the resource identities the record's second reading holds.")
    return document
