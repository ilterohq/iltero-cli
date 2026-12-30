"""A bundle and a scanner check mapping signed with a throwaway key, the trusted set that names the key, and run terms
pinned to the bundle."""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from iltero_schemas.ast import parse
from iltero_schemas.bundle import descriptor, signing_input, unsigned_bundle
from iltero_schemas.canonical.common.assertion_set import required_assertion_digest
from iltero_schemas.change_types import IAC_CHANGE, evaluates_assertion
from iltero_schemas.models.common.bundle import BundleAssertion, BundleDescriptor
from iltero_schemas.models.iac.scanner_check_mapping_descriptor import ScannerCheckMappingDescriptor
from iltero_schemas.scanner_check_mappings import SHIPPED_MAPPING
from iltero_schemas.scanner_check_mappings.iac import descriptor as mapping_descriptor
from iltero_schemas.signing.signature import P256_ORDER
from iltero_schemas.trust import SigningKey, SigningKeysFile, read_signing_keys_file
from iltero_schemas.vectors.vector_reports import vector_reader_signing_keys_file
from iltero_schemas.vectors.vector_signing_keys import signing_keys_file, vector_signing_keys_file_digest

from iltero.cloud.models.runs import RunTermsResponse
from tests.conftest import STARTER_FILES
from tests.unit.cloud.conftest import run_terms

# The shipped assertions an IaC change evaluates, as a server's bundle for an IaC run holds them.
SOURCES: Final = [
    text
    for text in (path.read_text(encoding="utf-8") for path in STARTER_FILES)
    if evaluates_assertion(IAC_CHANGE.name, parse(text))
]
# Every shipped assertion, the image assertions included.
ALL_SOURCES: Final = [path.read_text(encoding="utf-8") for path in STARTER_FILES]
KEY_ID: Final = "iltero-signing-test"
MINIMUM_CLI_VERSION: Final = "0.1.0"
# The server the test keys belong to, and the date the test files say they were issued.
ILTERO_SERVER: Final = "iltero.example"
ISSUED_AT: Final = "2026-11-01T00:00:00Z"
# The digest of the signing keys file a test stage checks with: the one the tests' reader gives.
SIGNING_KEYS_FILE_DIGEST: Final = vector_signing_keys_file_digest()
# One throwaway key for the module, and one more that the trusted set never names.
PRIVATE_KEY: Final = ec.generate_private_key(ec.SECP256R1())
OTHER_KEY: Final = ec.generate_private_key(ec.SECP256R1())


def key_entry(
    key: ec.EllipticCurvePrivateKey = PRIVATE_KEY,
    *,
    key_id: str = KEY_ID,
    status: str = "active",
) -> dict[str, Any]:
    """A signing-keys file's entry for ``key``."""
    der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return {
        "key_id": key_id,
        "algorithm": "ES256",
        "public_key": base64.b64encode(der).decode("ascii"),
        "spki_sha256": "sha256:" + hashlib.sha256(der).hexdigest(),
        "status": status,
        "valid_from": "2026-09-01T00:00:00Z",
        "retired_at": "2026-10-01T00:00:00Z" if status == "retired" else None,
        "revoked_at": "2026-10-01T00:00:00Z" if status == "revoked" else None,
        "revocation_reason": "compromised" if status == "revoked" else None,
    }


def signing_keys_bytes(entries: Sequence[Mapping[str, Any]] | None = None, *, expires_at: str | None = None) -> bytes:
    """A signing keys file of the test server, as a user would give it: no development key, the test key by default."""
    listed = sorted(entries if entries is not None else [key_entry()], key=lambda entry: entry["key_id"])
    document = signing_keys_file(listed, issued_at=ISSUED_AT, server=ILTERO_SERVER)
    return json.dumps(document | {"expires_at": expires_at}).encode()


def write_signing_keys(folder: Path, content: bytes) -> Path:
    """``content`` as a signing keys file only its owner may write, in ``folder``."""
    folder.mkdir(mode=0o700, exist_ok=True)
    path = folder / "signing-keys.json"
    path.write_bytes(content)
    path.chmod(0o600)
    return path


def trusted_keys(key: ec.EllipticCurvePrivateKey = PRIVATE_KEY, status: str = "active") -> Mapping[str, SigningKey]:
    """The trusted set that names ``key`` by ``KEY_ID``."""
    entry = key_entry(key, status=status)
    return read_entries([entry], development=False).keys


def read_entries(
    entries: Sequence[Mapping[str, Any]], *, development: bool, server: str = ILTERO_SERVER
) -> SigningKeysFile:
    """The signing keys file of ``server`` that lists ``entries``, as read."""
    document = signing_keys_file(sorted(entries, key=lambda e: e["key_id"]), issued_at=ISSUED_AT, server=server)
    return read_signing_keys_file(json.dumps(document).encode(), development=development)


# Bundles signed already, by what went into them. A bundle is built and signed once for each worker of the tests.
_SIGNED: dict[tuple[tuple[str, ...], str, ec.EllipticCurvePrivateKey, str, bool], BundleDescriptor] = {}


def signed(
    sources: list[str] = SOURCES,
    minimum_cli_version: str = MINIMUM_CLI_VERSION,
    *,
    key: ec.EllipticCurvePrivateKey = PRIVATE_KEY,
    key_id: str = KEY_ID,
    deterministic: bool = False,
) -> BundleDescriptor:
    """A bundle of ``sources`` signed by ``key``. A deterministic signature (RFC 6979) is the same on every run.

    The same arguments give the same signed bundle. Each caller gets its own copy, so a test that changes it
    changes nothing for another test.
    """
    cache_key = (tuple(sources), minimum_cli_version, key, key_id, deterministic)
    if cache_key not in _SIGNED:
        bundle = unsigned_bundle(sources, minimum_cli_version=minimum_cli_version)
        algorithm = ec.ECDSA(hashes.SHA256(), deterministic_signing=deterministic)
        r, s = decode_dss_signature(key.sign(signing_input(bundle, key_id=key_id), algorithm))
        _SIGNED[cache_key] = descriptor(
            bundle, key_id=key_id, signature=r.to_bytes(32, "big") + min(s, P256_ORDER - s).to_bytes(32, "big")
        )
    return _SIGNED[cache_key].model_copy(deep=True)


DESCRIPTOR: Final = signed()
# The id the server's catalog-wide mapping has. A served mapping is one of Iltero's, and never the starter mapping.
SERVED_MAPPING_ID: Final = "ILT.SCANNER_CHECKS.CATALOG"


def signed_mapping(
    *,
    key: ec.EllipticCurvePrivateKey = PRIVATE_KEY,
    key_id: str = KEY_ID,
    mapping: dict[str, Any] | None = None,
    deterministic: bool = False,
) -> ScannerCheckMappingDescriptor:
    """The scanner check mapping the server serves, signed by ``key``.

    ``mapping`` is the mapping to sign. By default it is the shipped entries under the catalog's id. A deterministic
    signature (RFC 6979) is the same on every run.
    """
    if mapping is None:
        mapping = SHIPPED_MAPPING.model_dump(mode="json", by_alias=True)
        mapping["metadata"]["id"] = SERVED_MAPPING_ID
    algorithm = ec.ECDSA(hashes.SHA256(), deterministic_signing=deterministic)
    r, s = decode_dss_signature(key.sign(mapping_descriptor.signing_input(mapping, key_id=key_id), algorithm))
    return mapping_descriptor.descriptor(
        mapping, key_id=key_id, signature=r.to_bytes(32, "big") + min(s, P256_ORDER - s).to_bytes(32, "big")
    )


def pinned_mapping(
    served: ScannerCheckMappingDescriptor, keys: Mapping[str, SigningKey] | None = None
) -> dict[str, str]:
    """The five values run settings name ``served`` by. ``keys`` is the trusted set, the test key's by default."""
    read = mapping_descriptor.read_scanner_check_mapping_descriptor(
        served, key_id=served.key_id, keys=trusted_keys() if keys is None else keys
    )
    return {
        "id": read.mapping.metadata.id,
        "version": read.mapping.metadata.version,
        "digest": served.digest,
        "descriptor_digest": read.descriptor_digest,
        "key_id": served.key_id,
    }


MAPPING_DESCRIPTOR: Final = signed_mapping()


def pinned_terms(
    served: BundleDescriptor = DESCRIPTOR, *, owed_from: BundleDescriptor | None = None, **pins: Any
) -> RunTermsResponse:
    """Run terms pinned to ``served``, owing the first two assertions of ``owed_from`` (``served`` by default)."""
    answer = run_terms()
    answer["run_settings"] |= pinned_settings(served, (owed_from or served).assertions[:2]) | pins
    return RunTermsResponse.model_validate(answer)


def pinned_settings(served: BundleDescriptor, owed: Sequence[BundleAssertion]) -> dict[str, Any]:
    """The run settings that pin a run to ``served`` and make it owe ``owed``."""
    return {
        "bundle": {"content_digest": served.content_digest, "tarball_digest": served.tarball_digest},
        "required_assertions": [{"id": a.id, "version": a.version, "digest": a.digest} for a in owed],
        "required_assertion_digest": required_assertion_digest((a.id, a.version, a.digest) for a in owed),
        "minimum_cli_version": served.minimum_cli_version,
    }


def signing_keys_file_of(keys: Mapping[str, SigningKey]) -> SigningKeysFile:
    """``keys`` as the signing keys file a check was given."""
    return vector_reader_signing_keys_file(keys)
