"""The run's scanner check mapping: trusted only when the contract's check passes, its signature verifies with a trusted
key, it is the one the run settings name, and the run's bundle has the same key."""

from __future__ import annotations

from typing import Any

import pytest

from iltero.assurance.bundle.build import ServedBundleIdentity
from iltero.cloud.credentials import RunToken
from iltero.cloud.models.run_settings import PinnedScannerCheckMapping
from iltero.cloud.scanner_check_mapping import fetch_scanner_check_mapping, trusted
from iltero.core.exceptions import IntegrityError
from tests.unit.cloud.conftest import Recorder, json_response
from tests.unit.cloud.signing import (
    DESCRIPTOR,
    KEY_ID,
    MAPPING_DESCRIPTOR,
    OTHER_KEY,
    SERVED_MAPPING_ID,
    SIGNING_KEYS_FILE_DIGEST,
    key_entry,
    pinned_mapping,
    read_entries,
    trusted_keys,
)

BUNDLE = ServedBundleIdentity(DESCRIPTOR.tarball_digest, DESCRIPTOR.content_digest, KEY_ID, SIGNING_KEYS_FILE_DIGEST)


def _pinned(**changes: str) -> PinnedScannerCheckMapping:
    return PinnedScannerCheckMapping.model_validate(pinned_mapping(MAPPING_DESCRIPTOR) | changes)


def test_the_genuine_pinned_mapping_is_trusted() -> None:
    result = trusted(MAPPING_DESCRIPTOR, _pinned(), BUNDLE, trusted_keys())
    assert result.mapping.metadata.id == SERVED_MAPPING_ID
    assert (result.digest, result.key_id) == (MAPPING_DESCRIPTOR.digest, KEY_ID)
    assert result.descriptor_digest == _pinned().descriptor_digest


def test_the_mapping_is_downloaded_with_the_run_token(run_token: RunToken) -> None:
    recorder = Recorder(json_response(200, MAPPING_DESCRIPTOR.model_dump(mode="json", by_alias=True)))
    signing_keys = read_entries([key_entry()], development=False)
    result = fetch_scanner_check_mapping(recorder.transport(), run_token, _pinned(), BUNDLE, signing_keys)
    assert recorder.requests[0].url.path == "/v1/assurance/scanner/check/mapping"
    assert recorder.requests[0].method == "GET"
    assert result.digest == MAPPING_DESCRIPTOR.digest


def test_a_key_the_trusted_set_does_not_name_is_refused() -> None:
    with pytest.raises(IntegrityError, match="fails its check: .*not trusted"):
        trusted(MAPPING_DESCRIPTOR, _pinned(), BUNDLE, {})


def test_a_revoked_key_is_refused() -> None:
    with pytest.raises(IntegrityError, match="fails its check: .*revoked"):
        trusted(MAPPING_DESCRIPTOR, _pinned(), BUNDLE, trusted_keys(status="revoked"))


def test_a_signature_by_another_key_is_refused() -> None:
    with pytest.raises(IntegrityError, match="signature of the scanner check mapping does not verify"):
        trusted(MAPPING_DESCRIPTOR, _pinned(), BUNDLE, trusted_keys(OTHER_KEY))


def test_a_changed_mapping_is_refused() -> None:
    changed: dict[str, Any] = MAPPING_DESCRIPTOR.model_dump(mode="json", by_alias=True)
    changed["mapping"]["metadata"]["version"] = "9.9.9"
    with pytest.raises(IntegrityError, match="fails its check: .*digest"):
        trusted(type(MAPPING_DESCRIPTOR).model_validate(changed), _pinned(), BUNDLE, trusted_keys())


@pytest.mark.parametrize(
    "named",
    [
        {"id": "ILT.SCANNER_CHECKS.OTHER"},
        {"version": "2.0.0"},
        {"digest": "sha256:" + "0" * 64},
        {"descriptor_digest": "sha256:" + "0" * 64},
        {"key_id": "iltero-signing-other"},
    ],
    ids=["id", "version", "digest", "descriptor digest", "key"],
)
def test_a_mapping_other_than_the_one_the_run_settings_name_is_refused(named: dict[str, str]) -> None:
    with pytest.raises(IntegrityError, match="other than the one the run settings name"):
        trusted(MAPPING_DESCRIPTOR, _pinned(**named), BUNDLE, trusted_keys())


def test_a_mapping_signed_by_another_key_than_the_bundle_is_refused() -> None:
    bundle = ServedBundleIdentity(
        DESCRIPTOR.tarball_digest, DESCRIPTOR.content_digest, "iltero-signing-other", SIGNING_KEYS_FILE_DIGEST
    )
    with pytest.raises(IntegrityError, match="signed by different keys"):
        trusted(MAPPING_DESCRIPTOR, _pinned(), bundle, trusted_keys())
