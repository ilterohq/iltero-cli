"""One unit's identity record, from what its readers found: the one entry point both commands use.

``iltero identity extract`` gives it a state alone, and the record lists
what the state holds. Post-deploy also gives it what left the state in the
apply. The tool's reconciliation found that with ``departures`` in
``identity/candidates.py``: only an object whose change the apply log and the
state show done is listed as having left.
"""

from __future__ import annotations

from collections.abc import Mapping

from iltero_schemas.models.iac.deployment import StateSource
from iltero_schemas.models.iac.resource_identities import IdentityRecord, StateReadFrom

from iltero.assurance.iac.identity.record import Removal, build_identity_record
from iltero.assurance.iac.identity.resolver import CloudResolver
from iltero.assurance.iac.identity.resolvers import RESOLVERS
from iltero.assurance.iac.readings import DigestedState
from iltero.assurance.iac.tools import tool_named


def unit_identity(
    *,
    unit: str,
    state: DigestedState,
    read_from: StateReadFrom,
    removal: Removal | None,
    resolvers: Mapping[str, CloudResolver] = RESOLVERS,
) -> IdentityRecord:
    """The unit's identity record: every resource of the state, and what left it when ``removal`` says so.

    ``read_from`` says where ``state`` came from: a state file, or the state a refresh-only plan read back. ``state``
    also holds the digest the record names it by. The record never keeps the state, which holds every value.

    By default every registered cloud resolver may bind, each with the types verified for it.
    """
    reading = state.reading
    return build_identity_record(
        unit=unit,
        state=StateSource(
            digest=state.digest.value,
            digest_version=state.digest.version,
            tool=reading.tool,
            tool_version=reading.tool_version,
        ),
        read_from=read_from,
        current=reading.resources,
        removal=removal,
        tool_data=tool_named(reading.tool).identity_tool_data(reading, None if removal is None else removal.apply),
        resolvers=resolvers,
    )
