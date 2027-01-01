"""Downloading the applied identities documents a runtime check run was served, and accepting only what the run
settings name.

An applied identities document says which cloud identifier each resource of one unit had after a tracked change was
applied. The run settings name one for each unit they serve, by the digest of the document's canonical JSON. The CLI
accepts a document only when all of these hold:

1. It is the file with that digest, and it is strict, canonical JSON.
2. It is in the contract's form and is about the unit the settings name it for.
3. The documents together stay within the limits of the contract on their bytes, resources and characters.

A document names resources, so no message repeats anything from it.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from typing import Any, Final

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import UnitName
from iltero_schemas.models.common.size_limits import MEBIBYTE
from iltero_schemas.models.iac.applied_identities import (
    MAX_APPLIED_IDENTITIES_BYTES,
    MAX_APPLIED_IDENTITIES_CHARACTERS,
    MAX_APPLIED_IDENTITIES_RESOURCES,
    AppliedIdentities,
    applied_identities_size_problem,
)
from iltero_schemas.models.iac.applied_identities_count import AppliedIdentitiesTally, applied_identities_count
from iltero_schemas.models.iac.runtime_resolutions import READ_DOCUMENT_LIMITS

from iltero.assurance.iac.runtime.check.documents import read_applied_identities
from iltero.cloud.credentials import RunToken
from iltero.cloud.file_answers import FileAnswer
from iltero.cloud.route import Route
from iltero.cloud.transport import SERVER, Transport
from iltero.core.exceptions import InvalidInputError

# The contract's limits on one document.
_DOCUMENT_LIMITS: Final = READ_DOCUMENT_LIMITS["resource_identities"]


class AppliedIdentitiesScope(StrictModel):
    """Which unit's document is asked for."""

    unit: UnitName


GET_APPLIED_IDENTITIES: Final[Route[Any, FileAnswer, RunToken, Any]] = Route(
    name="get_applied_identities",
    purpose="fetching a unit's applied identities",
    peer=SERVER,
    method="GET",
    path="assurance/runtime/identities",
    credential=RunToken,
    query=AppliedIdentitiesScope,
    request=None,
    answer=FileAnswer,
    success=200,
    statuses=frozenset({200, 401, 404, 429, 503}),
    answer_cap=_DOCUMENT_LIMITS.max_bytes,
    idempotent=True,
    body_is_file=False,
    other_answers={},
    request_cap=None,
)


def fetch_applied_identities(
    transport: Transport, token: RunToken, entries: Sequence[AppliedIdentities]
) -> dict[str, bytes]:
    """The bytes of every document ``entries`` name, by digest, exactly as the server sent them.

    Raise ``IntegrityError`` for a document that does not have its digest or is about another unit, and
    ``InvalidInputError`` for one that cannot be used or for documents past a limit.
    """
    tally = AppliedIdentitiesTally()
    kept: dict[str, bytes] = {}
    for entry in entries:
        # The sentence for a missing document names the unit, so each request has its own.
        missing = (
            f"has no applied identities document for unit {entry.unit}, although the run settings name one. The check "
            "stops."
        )
        route = replace(GET_APPLIED_IDENTITIES, status_errors={404: missing})
        got = transport.answered(route, token, query=AppliedIdentitiesScope(unit=entry.unit))
        if got.file is None:
            raise AssertionError("unreachable: the route answers a file or raises")
        if applied_identities_size_problem([len(data) for data in (*kept.values(), got.file)]) is not None:
            raise InvalidInputError(
                "The applied identities documents of this run are too large together. The CLI reads at most "
                f"{MAX_APPLIED_IDENTITIES_BYTES // MEBIBYTE} MiB."
            )
        past_a_limit = tally.add(applied_identities_count(read_applied_identities(got.file, entry)))
        if past_a_limit is not None:
            raise InvalidInputError(
                "The applied identities documents of this run name too much together. The CLI reads at most "
                f"{MAX_APPLIED_IDENTITIES_RESOURCES} resources, and {MAX_APPLIED_IDENTITIES_CHARACTERS} characters of "
                f"their addresses, identifiers and types. The document of unit {entry.unit} passes that."
            )
        kept[entry.digest] = got.file
    return kept
