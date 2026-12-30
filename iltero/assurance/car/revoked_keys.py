"""Which keys that a record's documents name the signing keys file lists as revoked, in words."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from iltero_schemas.models.common.car import CAR
from iltero_schemas.statement.envelope import read_envelope
from iltero_schemas.trust import SigningKey

from iltero.assurance.bundle.served_keys import revoked_bundle_keys
from iltero.assurance.car.signer import envelope_key_id


def _listed_as_revoked(key_ids: Sequence[str], named_by: str) -> str:
    word = "key" if len(key_ids) == 1 else "keys"
    return f"The signing keys file given lists {word} {' and '.join(key_ids)}, which {named_by}, as revoked."


def revoked_keys_sentence(car: CAR, keys: Mapping[str, SigningKey], statement: bytes | None) -> str | None:
    """That ``keys`` lists as revoked a key that a served bundle of ``car``, or the run statement ``statement``, names
    as its signer. Each document that names such a key is said. ``None`` when ``keys`` lists none of them so."""
    found = []
    bundle_keys = revoked_bundle_keys(car, keys)
    if bundle_keys:
        found.append(_listed_as_revoked(bundle_keys, "an assertion bundle names as its signer"))
    of_statement = envelope_key_id(read_envelope, statement)
    if of_statement is not None and of_statement in keys and not keys[of_statement].can_verify:
        found.append(_listed_as_revoked([of_statement], "the run statement names as its signer"))
    return " ".join(found) or None
