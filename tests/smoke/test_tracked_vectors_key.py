"""The development key that signs the sample records of tracked runs is the one the contract lists."""

from __future__ import annotations

from cryptography.hazmat.primitives import serialization

from tests.smoke.tracked_vectors import VECTOR_KEY, VECTOR_KEY_ID, vector_keys


def test_the_development_public_key_is_the_one_the_contract_lists() -> None:
    ours = VECTOR_KEY.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert vector_keys()[VECTOR_KEY_ID].public_key_der == ours
