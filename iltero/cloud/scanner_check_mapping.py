"""Downloading the scanner check mapping a run of a stack pinned, and trusting it only after every check passes.

A scanner check mapping says which checks of which scanner decide an assertion. In a run the server opened, a plan
stage that runs scanners, and the runtime stage of a runtime check, read scanner reports with the mapping the server
pinned when the run opened, and with no other. Before the CLI reads any report with it, it checks, in order:

1. The contract package's own check passes. The descriptor names a key the signing keys file lists, the mapping is
   one of Iltero's, and its digest is the digest of its content.
2. The ES256 signature verifies with that key.
3. The mapping is the one the run settings name: the same id, version, digest, descriptor digest and key.
4. The key is the one that signed the run's bundle.

The keys are those of the server's signing keys file. A failure stops the stage. The CLI never falls back to the
mapping it ships.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from iltero_schemas.models.iac.scanner_check_mapping_descriptor import (
    MAX_SERVED_SCANNER_CHECK_MAPPING_BYTES,
    ScannerCheckMappingDescriptor,
)
from iltero_schemas.scanner_check_mappings import (
    ScannerCheckMappingDescriptorError,
    check_scanner_check_mapping_descriptor,
)
from iltero_schemas.trust import SigningKey, SigningKeysFile

from iltero.assurance.bundle.build import ServedBundleIdentity
from iltero.assurance.bundle.trust import verify_es256
from iltero.assurance.run.origin import ServedScannerCheckMapping
from iltero.cloud.credentials import RunToken
from iltero.cloud.models.run_settings import PinnedScannerCheckMapping
from iltero.cloud.route import Route
from iltero.cloud.transport import SERVER, Transport
from iltero.core.exceptions import IntegrityError

# The largest answer read: a mapping at the contract's size limit, written out with room for the descriptor around it.
SCANNER_CHECK_MAPPING_ANSWER_CAP: Final = 2 * MAX_SERVED_SCANNER_CHECK_MAPPING_BYTES

GET_SCANNER_CHECK_MAPPING: Final[Route[Any, ScannerCheckMappingDescriptor, RunToken, Any]] = Route(
    name="get_scanner_check_mapping",
    purpose="fetching the run's scanner check mapping",
    peer=SERVER,
    method="GET",
    path="assurance/scanner/check/mapping",
    credential=RunToken,
    query=None,
    request=None,
    answer=ScannerCheckMappingDescriptor,
    success=200,
    statuses=frozenset({200, 401, 429, 503}),
    answer_cap=SCANNER_CHECK_MAPPING_ANSWER_CAP,
    idempotent=True,
    body_is_file=False,
    other_answers={},
    request_cap=None,
)


def fetch_scanner_check_mapping(
    transport: Transport,
    token: RunToken,
    pinned: PinnedScannerCheckMapping,
    bundle: ServedBundleIdentity,
    signing_keys: SigningKeysFile,
) -> ServedScannerCheckMapping:
    """Download the scanner check mapping of the token's run and return it once ``trusted`` accepts it."""
    return trusted(transport.call(GET_SCANNER_CHECK_MAPPING, token), pinned, bundle, signing_keys.keys)


def trusted(
    served: ScannerCheckMappingDescriptor,
    pinned: PinnedScannerCheckMapping,
    bundle: ServedBundleIdentity,
    keys: Mapping[str, SigningKey],
) -> ServedScannerCheckMapping:
    """``served`` once it passes every check above under ``keys``. Raise ``IntegrityError`` otherwise.

    ``pinned`` is the mapping the run settings name, and ``bundle`` names the run's verified bundle.
    """
    try:
        checked = check_scanner_check_mapping_descriptor(served, keys)
    except ScannerCheckMappingDescriptorError as exc:
        raise IntegrityError(f"The scanner check mapping fails its check: {exc}") from exc
    verify_es256(checked.key, checked.signed, checked.signature, document="the scanner check mapping")
    metadata = checked.mapping.metadata
    received = (metadata.id, metadata.version, served.digest, checked.descriptor_digest, served.key_id)
    named = (pinned.id, pinned.version, pinned.digest, pinned.descriptor_digest, pinned.key_id)
    if received != named:
        raise IntegrityError("The server sent a scanner check mapping other than the one the run settings name.")
    if served.key_id != bundle.key_id:
        raise IntegrityError("The scanner check mapping and the run's bundle are signed by different keys.")
    return ServedScannerCheckMapping(
        checked.mapping, served.digest, checked.descriptor_digest, served.key_id, served.signature
    )
