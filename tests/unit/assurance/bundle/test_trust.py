"""A bundle's signature: checked with a key of the signing keys file, covering exactly the bundle's files."""

from __future__ import annotations

import base64
import dataclasses
import json
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from iltero_schemas.bundle.build import SIGNATURES, tarball
from iltero_schemas.bundle.check import read_tarball
from iltero_schemas.opa import CAPABILITIES_DIGEST
from iltero_schemas.signing.signature import (
    BUNDLE_SIGNING_SCOPE,
    P256_ORDER,
    SCANNER_CHECK_MAPPING_SIGNING_SCOPE,
    SigningScope,
    base64url,
    signing_input,
)

from iltero.assurance.bundle.trust import (
    check_kept_bundle,
    es256_signature_verifies,
    signed_files,
    verify_es256,
)
from iltero.core.exceptions import IntegrityError
from tests.unit.cloud.signing import DESCRIPTOR, KEY_ID, OTHER_KEY, PRIVATE_KEY, trusted_keys

SERVED = base64.b64decode(DESCRIPTOR.tarball)


def _repacked(**changes: bytes) -> bytes:
    return tarball({**read_tarball(SERVED), **changes})


def test_a_genuine_bundle_verifies_with_its_key() -> None:
    signed = signed_files(SERVED, trusted_keys())
    assert signed.key_id == KEY_ID and SIGNATURES in signed.files


def test_a_key_the_signing_keys_file_does_not_list_is_refused_and_named() -> None:
    with pytest.raises(IntegrityError, match=f"signed by key '{KEY_ID}', which the signing keys file does not list"):
        signed_files(SERVED, {})


def test_a_revoked_key_is_refused_and_said_to_be_revoked() -> None:
    revoked = {key_id: replace(key, status="revoked") for key_id, key in trusted_keys().items()}
    with pytest.raises(IntegrityError, match="which the signing keys file lists as revoked"):
        signed_files(SERVED, revoked)


def test_a_signature_by_another_key_is_refused() -> None:
    with pytest.raises(IntegrityError, match="does not verify"):
        signed_files(SERVED, trusted_keys(OTHER_KEY))


def test_a_file_added_after_signing_is_refused() -> None:
    with pytest.raises(IntegrityError, match="exactly the bundle's files"):
        signed_files(_repacked(**{"extra.rego": b"package extra\n"}), trusted_keys())


def test_a_file_changed_after_signing_is_refused() -> None:
    name = next(name for name in read_tarball(SERVED) if name.endswith(".rego"))
    with pytest.raises(IntegrityError, match="is not the file"):
        signed_files(_repacked(**{name: b"package changed\n"}), trusted_keys())


def test_a_signature_of_another_length_is_refused() -> None:
    key = next(iter(trusted_keys().values()))
    with pytest.raises(IntegrityError, match="64 bytes"):
        verify_es256(key, b"signed", b"\0" * 63, document="the bundle")


def test_a_record_that_names_the_bundle_s_key_and_content_digest_gets_the_content_digest_back() -> None:
    signed = signed_files(SERVED, trusted_keys())
    names = check_kept_bundle(
        signed, content_digest=DESCRIPTOR.content_digest, key_id=KEY_ID, capabilities_digest=CAPABILITIES_DIGEST
    )
    assert names == DESCRIPTOR.content_digest


@pytest.mark.parametrize(
    ("content_digest", "key_id", "allowlist", "message"),
    [
        (
            DESCRIPTOR.content_digest,
            "another-key",
            CAPABILITIES_DIGEST,
            "not the key 'another-key' that the record names",
        ),
        (DESCRIPTOR.content_digest, None, CAPABILITIES_DIGEST, "not the key None that the record names"),
        ("sha256:" + "0" * 64, KEY_ID, CAPABILITIES_DIGEST, "content digest is not the one the record names"),
        (None, KEY_ID, CAPABILITIES_DIGEST, "content digest is not the one the record names"),
        (DESCRIPTOR.content_digest, KEY_ID, "sha256:" + "0" * 64, "a different list of allowed evaluator functions"),
    ],
    ids=["another key", "no key", "another content digest", "no content digest", "another allowlist"],
)
def test_a_record_that_misnames_the_kept_bundle_is_refused(
    content_digest: str | None, key_id: str | None, allowlist: str, message: str
) -> None:
    signed = signed_files(SERVED, trusted_keys())
    with pytest.raises(IntegrityError, match=message):
        check_kept_bundle(signed, content_digest=content_digest, key_id=key_id, capabilities_digest=allowlist)


def _resigned(scope: SigningScope, *, key_id: str = KEY_ID) -> bytes:
    """The served bundle with its file list signed again by the trusted key, under ``scope`` and naming ``key_id``."""
    files = read_tarball(SERVED)
    (token,) = json.loads(files[SIGNATURES])["signatures"]
    listed = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))["files"]
    signed = signing_input(key_id=key_id, scope=scope, payload={"files": listed})
    r, s = decode_dss_signature(PRIVATE_KEY.sign(signed, ec.ECDSA(hashes.SHA256())))
    raw = r.to_bytes(32, "big") + min(s, P256_ORDER - s).to_bytes(32, "big")
    document = json.dumps({"signatures": [f"{signed.decode()}.{base64url(raw).decode()}"]}).encode()
    return _repacked(**{SIGNATURES: document})


def test_a_bundle_signed_again_under_the_bundle_scope_verifies() -> None:
    """The check below refuses only the scope and the key, not a signature made the same way."""
    assert signed_files(_resigned(BUNDLE_SIGNING_SCOPE), trusted_keys()).key_id == KEY_ID


def test_a_signature_made_for_a_scanner_check_mapping_is_refused_as_a_bundle_signature() -> None:
    """The same keys sign served scanner check mappings, so a bundle's signature must say it signs a bundle."""
    with pytest.raises(IntegrityError, match="is not a bundle signature"):
        signed_files(_resigned(SCANNER_CHECK_MAPPING_SIGNING_SCOPE), trusted_keys())


def test_a_signature_naming_another_key_in_its_payload_than_its_header_is_refused() -> None:
    files = read_tarball(_resigned(BUNDLE_SIGNING_SCOPE, key_id="another-key"))
    (token,) = json.loads(files[SIGNATURES])["signatures"]
    header, payload, sig = token.split(".")
    forged_header = base64url(json.dumps({"alg": "ES256", "kid": KEY_ID, "typ": "JWT"}, sort_keys=True).encode())
    document = json.dumps({"signatures": [f"{forged_header.decode()}.{payload}.{sig}"]}).encode()
    with pytest.raises(IntegrityError, match="is not a bundle signature"):
        signed_files(_repacked(**{SIGNATURES: document}), trusted_keys())


def _raw(signature_der: bytes) -> bytes:
    r, s = decode_dss_signature(signature_der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _der(key: ec.EllipticCurvePrivateKey) -> bytes:
    return next(iter(trusted_keys(key).values())).public_key_der


SIGNED = b"the bytes a bundle's key signs"
SIGNATURE = _raw(PRIVATE_KEY.sign(SIGNED, ec.ECDSA(hashes.SHA256())))


def test_a_genuine_signature_verifies() -> None:
    assert es256_signature_verifies(_der(PRIVATE_KEY), SIGNED, SIGNATURE) is True


@pytest.mark.parametrize(
    ("public_key_der", "signed", "signature"),
    [
        (_der(OTHER_KEY), SIGNED, SIGNATURE),
        (_der(PRIVATE_KEY), SIGNED + b"!", SIGNATURE),
        (_der(PRIVATE_KEY), SIGNED, SIGNATURE[:-1] + bytes([SIGNATURE[-1] ^ 1])),
        (_der(PRIVATE_KEY), SIGNED, SIGNATURE[:63]),
        (_der(PRIVATE_KEY), SIGNED, b""),
        (_der(PRIVATE_KEY), SIGNED, b"\0" * 64),
        (_der(PRIVATE_KEY), SIGNED, P256_ORDER.to_bytes(32, "big") + SIGNATURE[32:]),
        (b"not a key", SIGNED, SIGNATURE),
        (
            ec.generate_private_key(ec.SECP384R1())
            .public_key()
            .public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo),
            SIGNED,
            SIGNATURE,
        ),
    ],
    ids=[
        "another key",
        "other signed bytes",
        "a flipped bit",
        "a byte short",
        "empty",
        "r and s zero",
        "r at the curve order",
        "bytes that are no key",
        "a P-384 key",
    ],
)
def test_a_signature_that_does_not_verify_is_false_and_never_raises(
    public_key_der: bytes, signed: bytes, signature: bytes
) -> None:
    assert es256_signature_verifies(public_key_der, signed, signature) is False


def test_a_high_s_signature_still_verifies_because_the_contract_refuses_it_first() -> None:
    """ECDSA accepts both forms of a signature. The contract refuses the high-S form before it calls the check."""
    s = int.from_bytes(SIGNATURE[32:], "big")
    high = SIGNATURE[:32] + (P256_ORDER - s).to_bytes(32, "big")
    assert es256_signature_verifies(_der(PRIVATE_KEY), SIGNED, high) is True


def test_a_key_that_is_no_key_is_an_integrity_failure_where_a_bundle_is_checked() -> None:
    key = dataclasses.replace(next(iter(trusted_keys().values())), public_key_der=b"not a key")
    with pytest.raises(IntegrityError, match="is not a P-256 key"):
        verify_es256(key, SIGNED, SIGNATURE, document="the bundle")
