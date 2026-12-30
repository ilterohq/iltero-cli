"""The run's bundle: trusted only when it is the pinned one, checked by the contract, and signed by a trusted key."""

from __future__ import annotations

import pytest

from iltero.cloud import cli_version
from iltero.cloud.bundles import fetch_bundle, trusted
from iltero.cloud.credentials import RunToken
from iltero.core.exceptions import EvaluatorError, IntegrityError
from tests.unit.cloud.conftest import Recorder, json_response
from tests.unit.cloud.signing import (
    DESCRIPTOR,
    KEY_ID,
    OTHER_KEY,
    SOURCES,
    pinned_terms,
    signed,
    signing_keys_file_of,
    trusted_keys,
)

API_URL = "https://api.iltero.example/v1"
NAMED = "given for development"


def test_a_genuine_pinned_bundle_is_trusted() -> None:
    result = trusted(
        DESCRIPTOR, pinned_terms(), signing_keys_file_of(trusted_keys()), API_URL, signing_keys_named=NAMED
    )
    assert result.key_id == KEY_ID
    assert result.descriptor == DESCRIPTOR


def test_the_bundle_is_downloaded_with_the_run_token(run_token: RunToken) -> None:
    recorder = Recorder(json_response(200, DESCRIPTOR.model_dump(mode="json", by_alias=True)))
    result = fetch_bundle(
        recorder.transport(),
        run_token,
        pinned_terms(),
        signing_keys_file_of(trusted_keys()),
        API_URL,
        signing_keys_named=NAMED,
    )
    assert recorder.requests[0].url.path == "/v1/assurance/bundle"
    assert result.descriptor.tarball_digest == DESCRIPTOR.tarball_digest


def test_a_bundle_other_than_the_pinned_one_is_refused() -> None:
    other = signed(SOURCES[:3])
    with pytest.raises(IntegrityError, match="the run settings name"):
        trusted(other, pinned_terms(), signing_keys_file_of(trusted_keys()), API_URL, signing_keys_named=NAMED)


def test_a_key_the_signing_keys_file_does_not_list_is_refused_and_the_message_names_both_servers() -> None:
    with pytest.raises(IntegrityError) as caught:
        trusted(DESCRIPTOR, pinned_terms(), signing_keys_file_of({}), API_URL, signing_keys_named=NAMED)
    message = caught.value.message
    assert f"signed by key {KEY_ID}" in message and "for development does not list" in message
    assert "linked to api.iltero.example." in message


def test_a_revoked_key_is_refused_and_the_message_says_revoked() -> None:
    with pytest.raises(IntegrityError, match="lists as revoked") as caught:
        trusted(
            DESCRIPTOR,
            pinned_terms(),
            signing_keys_file_of(trusted_keys(status="revoked")),
            API_URL,
            signing_keys_named=NAMED,
        )
    assert "does not list" not in caught.value.message


def test_a_signature_by_another_key_is_refused() -> None:
    with pytest.raises(IntegrityError, match="does not verify"):
        trusted(
            DESCRIPTOR, pinned_terms(), signing_keys_file_of(trusted_keys(OTHER_KEY)), API_URL, signing_keys_named=NAMED
        )


def test_a_changed_source_is_refused() -> None:
    changed = DESCRIPTOR.model_copy(
        update={
            "assertions": [
                DESCRIPTOR.assertions[0].model_copy(update={"source": SOURCES[1]}),
                *DESCRIPTOR.assertions[1:],
            ]
        }
    )
    with pytest.raises(IntegrityError, match="fails its check"):
        trusted(changed, pinned_terms(), signing_keys_file_of(trusted_keys()), API_URL, signing_keys_named=NAMED)


def test_an_owed_assertion_missing_from_the_bundle_is_refused() -> None:
    smaller = signed(SOURCES[:1])
    with pytest.raises(IntegrityError, match="lacks an assertion the run requires"):
        trusted(
            smaller,
            pinned_terms(smaller, owed_from=DESCRIPTOR),
            signing_keys_file_of(trusted_keys()),
            API_URL,
            signing_keys_named=NAMED,
        )


def test_a_cli_older_than_the_bundle_allows_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli_version, "__version__", "0.0.9")
    with pytest.raises(EvaluatorError, match="requires at least"):
        trusted(DESCRIPTOR, pinned_terms(), signing_keys_file_of(trusted_keys()), API_URL, signing_keys_named=NAMED)


def test_a_source_build_with_no_version_is_too_old(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli_version, "__version__", "0.0.0+unknown")
    with pytest.raises(EvaluatorError, match="requires at least"):
        trusted(DESCRIPTOR, pinned_terms(), signing_keys_file_of(trusted_keys()), API_URL, signing_keys_named=NAMED)


def test_run_settings_and_bundle_naming_different_minimum_versions_are_refused() -> None:
    with pytest.raises(IntegrityError, match="different minimum CLI versions"):
        trusted(
            DESCRIPTOR,
            pinned_terms(minimum_cli_version="0.0.1"),
            signing_keys_file_of(trusted_keys()),
            API_URL,
            signing_keys_named=NAMED,
        )


@pytest.mark.parametrize("version", ["0.1.0rc1", "0.1.0.dev3", "0.1.0a1"])
def test_a_pre_release_of_the_oldest_allowed_version_is_too_old(version: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli_version, "__version__", version)
    with pytest.raises(EvaluatorError, match="requires at least"):
        trusted(DESCRIPTOR, pinned_terms(), signing_keys_file_of(trusted_keys()), API_URL, signing_keys_named=NAMED)


def test_a_local_build_of_the_allowed_version_is_not_too_old(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli_version, "__version__", "0.1.0+local")
    assert trusted(
        DESCRIPTOR, pinned_terms(), signing_keys_file_of(trusted_keys()), API_URL, signing_keys_named=NAMED
    ).owed
