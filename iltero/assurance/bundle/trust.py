"""Whether a bundle was signed by a key the signing keys file lists. The check is the same when it is served and when
it is kept.

The keys come from the server's signing keys file (``signing_keys``). A server signs
everything with one key, and the signature says what kind of document it is over. A
signature is ES256 (ECDSA on the P-256 curve, over SHA-256) of a header and a payload.
The payload names every file of the bundle and the digest of its bytes.

A bundle the server serves is checked here before it is used. A bundle a
record kept is checked here again by ``record verify`` and ``record replay``, so a
reader can tell a bundle the server signed from one written afterwards.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.serialization import load_der_public_key
from iltero_schemas.bundle import BundleError
from iltero_schemas.bundle.build import MANIFEST, SIGNATURES
from iltero_schemas.bundle.check import read_tarball
from iltero_schemas.signing.signature import BUNDLE_SIGNING_SCOPE, SIGNATURE_BYTES, SIGNING_ALGORITHM
from iltero_schemas.trust import KeyNotHeldError, SigningKey, held_key

from iltero.core.exceptions import IntegrityError

# How the payload names the digest of each file.
_FILE_DIGEST_ALGORITHM: Final = "SHA-256"


@dataclass(frozen=True)
class SignedFiles:
    """A bundle's files, every one covered by a signature this CLI verified, and the key that made it."""

    key_id: str
    files: Mapping[str, bytes]


def verify_es256(key: SigningKey, signed: bytes, signature: bytes, *, document: str) -> None:
    """Raise unless ``signature`` (r then s, 32 bytes each) is ``key``'s ES256 signature over ``signed``.

    ``document`` names the signed document in the message, such as "the bundle".
    """
    if len(signature) != SIGNATURE_BYTES:
        raise IntegrityError(f"An {SIGNING_ALGORITHM} signature must be {SIGNATURE_BYTES} bytes.")
    public_key = _p256_key(key.public_key_der)
    if public_key is None:
        raise IntegrityError(f"Key {key.key_id!r} is not a P-256 key.")
    if not _verifies(public_key, signed, signature):
        raise IntegrityError(f"The signature of {document} does not verify with key {key.key_id!r}.")


def es256_signature_verifies(public_key_der: bytes, signed: bytes, signature: bytes) -> bool:
    """Whether ``signature`` (r then s, 32 bytes each) is an ES256 signature over ``signed`` by the P-256 key whose
    SubjectPublicKeyInfo is ``public_key_der``. The contract calls it to check a bundle a record kept, after it has
    refused a signature that is not in its one canonical (low-S) form. It returns False for any key or signature it
    cannot read."""
    if len(signature) != SIGNATURE_BYTES:
        return False
    public_key = _p256_key(public_key_der)
    return public_key is not None and _verifies(public_key, signed, signature)


def _p256_key(public_key_der: bytes) -> ec.EllipticCurvePublicKey | None:
    """The key ``public_key_der`` holds, or ``None`` when it is not a P-256 key."""
    try:
        public_key = load_der_public_key(public_key_der)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        return None
    if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(public_key.curve, ec.SECP256R1):
        return None
    return public_key


def _verifies(public_key: ec.EllipticCurvePublicKey, signed: bytes, signature: bytes) -> bool:
    half = SIGNATURE_BYTES // 2
    der = encode_dss_signature(int.from_bytes(signature[:half], "big"), int.from_bytes(signature[half:], "big"))
    try:
        public_key.verify(der, signed, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


def signed_files(tarball: bytes, keys: Mapping[str, SigningKey]) -> SignedFiles:
    """The files of ``tarball`` once its one signature verifies with a key the signing keys file lists and covers
    exactly those files."""
    try:
        files = read_tarball(tarball)
    except BundleError as exc:
        raise IntegrityError(f"The CLI cannot read the bundle: {exc}") from exc
    if SIGNATURES not in files:
        raise IntegrityError(f"The bundle holds no {SIGNATURES}.")
    header, payload, signed, signature = _token(files[SIGNATURES])
    key_id = header.get("kid")
    if header.get("alg") != SIGNING_ALGORITHM or not isinstance(key_id, str):
        raise IntegrityError(
            f"The bundle is not signed with {SIGNING_ALGORITHM} by a key that the signing keys file lists ({key_id!r})."
        )
    try:
        key = held_key(keys, key_id)
    except KeyNotHeldError:
        raise IntegrityError(
            f"The bundle is signed by key {key_id!r}, which the signing keys file does not list."
        ) from None
    if not key.can_verify:
        raise IntegrityError(f"The bundle is signed by key {key_id!r}, which the signing keys file lists as revoked.")
    # The same key signs other documents too. The signature must say it signs a bundle, with the key it names.
    if payload.get("scope") != BUNDLE_SIGNING_SCOPE or payload.get("keyid") != key_id:
        raise IntegrityError("The bundle's signature is not a bundle signature made with the key it names.")
    verify_es256(key, signed, signature, document="the bundle")
    listed = _listed(payload)
    if set(listed) != set(files) - {SIGNATURES}:
        raise IntegrityError("The bundle's signature does not cover exactly the bundle's files.")
    for name, expected in listed.items():
        if hashlib.sha256(files[name]).hexdigest() != expected:
            raise IntegrityError(f"{name} is not the file that the bundle's signature covers.")
    return SignedFiles(key.key_id, files)


def check_kept_bundle(
    signed: SignedFiles, *, content_digest: str | None, key_id: str | None, capabilities_digest: str
) -> str:
    """Check that the record names the key that signed the bundle and the bundle's content digest. Return that digest.

    The manifest keeps the content digest under the evaluator's key ``revision``, and the evaluator's allowlist
    digest in its metadata. The signature covers the manifest, so both are what the server signed.
    """
    if signed.key_id != key_id:
        raise IntegrityError(
            f"The bundle was signed by key {signed.key_id!r}, not the key {key_id!r} that the record names."
        )
    try:
        manifest = json.loads(signed.files[MANIFEST])
        revision, allowlist = manifest["revision"], manifest["metadata"]["iltero"]["capabilities_digest"]
    except (KeyError, TypeError, ValueError, RecursionError):
        raise IntegrityError(f"The bundle's {MANIFEST} does not name its content digest.") from None
    if not isinstance(revision, str) or revision != content_digest:
        raise IntegrityError("The bundle's content digest is not the one the record names.")
    if allowlist != capabilities_digest:
        raise IntegrityError(
            "The bundle was built with a different list of allowed evaluator functions from the one the record names."
        )
    return revision


def _token(document: bytes) -> tuple[dict[str, Any], dict[str, Any], bytes, bytes]:
    """The header, the payload, the bytes signed and the signature of a bundle's one signature."""
    try:
        (token,) = json.loads(document)["signatures"]
        header, payload, encoded = token.split(".")
        return _decoded(header), _decoded(payload), f"{header}.{payload}".encode("ascii"), _bytes(encoded)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, binascii.Error):
        raise IntegrityError(f"{SIGNATURES} must hold exactly one signature.") from None


def _listed(payload: dict[str, Any]) -> dict[str, str]:
    """Every file the payload names, with the hex digest it gives. A file named twice is refused."""
    try:
        entries = [(f["name"], f["hash"]) for f in payload["files"] if f["algorithm"] == _FILE_DIGEST_ALGORITHM]
    except (KeyError, TypeError):
        raise IntegrityError(f"{SIGNATURES} does not list the bundle's files.") from None
    if len(entries) != len(payload["files"]) or len({name for name, _ in entries}) != len(entries):
        raise IntegrityError(f"{SIGNATURES} lists a file twice, or with another digest algorithm.")
    return dict(entries)


def _decoded(part: str) -> dict[str, Any]:
    value = json.loads(_bytes(part))
    if not isinstance(value, dict):
        raise ValueError("not a JSON object")
    return value


def _bytes(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
