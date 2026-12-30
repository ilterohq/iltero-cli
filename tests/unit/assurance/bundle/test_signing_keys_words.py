"""The sentences about a signing keys file that name what the user can do."""

from __future__ import annotations

import pytest
from iltero_schemas.trust import read_signing_keys_file

from iltero.assurance.bundle.signing_keys import SigningKeysSource, signing_keys_file_expired
from iltero.assurance.car.not_given import bundle_signature_not_checked
from tests.unit.cloud.signing import signing_keys_bytes

_EXPIRED_AT = "2026-11-15T00:00:00Z"
_ADDRESS = "https://api.example.test/v1"


@pytest.mark.parametrize("option_offered", [True, False])
def test_the_option_is_named_only_by_a_command_that_has_it(option_offered: bool) -> None:
    source = SigningKeysSource(None, option_offered=option_offered)
    said = bundle_signature_not_checked(["key-1"], source)
    assert ("--signing-keys-file" in said) is option_offered
    assert "ILTERO_SIGNING_KEYS_FILE" in said


def test_an_expired_downloaded_file_says_who_can_publish_a_current_one() -> None:
    file = read_signing_keys_file(signing_keys_bytes(expires_at=_EXPIRED_AT), development=False)
    assert signing_keys_file_expired(file, downloaded_from=_ADDRESS) == (
        f"The signing keys file downloaded from {_ADDRESS} expired at {_EXPIRED_AT}. Ask the server's operator to "
        "publish a current file."
    )
    given = signing_keys_file_expired(file, downloaded_from=None)
    assert _EXPIRED_AT in given and "publish a current file" not in given


def test_a_file_with_no_expiry_date_is_never_said_to_have_expired() -> None:
    file = read_signing_keys_file(signing_keys_bytes(), development=False)
    with pytest.raises(ValueError, match="no expiry date"):
        signing_keys_file_expired(file, downloaded_from=None)
