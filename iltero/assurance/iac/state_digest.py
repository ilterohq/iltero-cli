"""The digest a record names a state by.

A record never keeps the state. A run the server opened names it by the keyed digest of its bytes. A local run
names it by the digest of the state as the record's redaction policy leaves it. The CLI refuses a state it cannot
redact as invalid input.
"""

from __future__ import annotations

from iltero_schemas.canonical import CanonicalizationError
from iltero_schemas.redaction.common.apply import RedactionError
from iltero_schemas.redaction.common.policy import RedactionPolicy
from iltero_schemas.redaction.iac.state import redacted_state_digest

from iltero.assurance.adapters._io import check_shape
from iltero.assurance.iac.readings import DigestedState, StateDigest, StateReading
from iltero.assurance.run.digest_rule import DigestRule
from iltero.core.exceptions import InvalidInputError


def state_digest(digests: DigestRule, state: StateReading, policy: RedactionPolicy, *, named: str) -> StateDigest:
    """The digest the run names ``state`` by, under the record's ``policy``. ``named`` names the state in a message.

    Raises ``InvalidInputError`` when the state cannot be redacted, such as a shape the tool does not write, a value
    with no canonical form, or nesting deeper than the contract reads.
    """

    def redacted() -> str:
        # A marker the state already holds would pass for a value redaction hid, whatever that value was.
        check_shape(state.document, named)
        try:
            return redacted_state_digest(state.tool, state.document, policy)
        except (RedactionError, CanonicalizationError) as error:
            raise InvalidInputError(f"{named}: {str(error).rstrip('.')}.") from None
        except RecursionError:
            raise InvalidInputError(f"{named}: The state is nested more deeply than the CLI can read.") from None

    value, version = digests.state(state.tool, state.source_digest, redacted)
    return StateDigest(value, version)


def digested(digests: DigestRule, state: StateReading, policy: RedactionPolicy, *, named: str) -> DigestedState:
    """``state`` with the digest the run names it by."""
    return DigestedState(state, state_digest(digests, state, policy, named=named))
