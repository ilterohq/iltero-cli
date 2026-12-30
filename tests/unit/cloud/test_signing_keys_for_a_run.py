"""The signing keys file a stage of a run the server opens needs before anything is sent, and its exit codes."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.trust import SigningKeysFile

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.cloud.session import signing_keys_for_a_run
from iltero.core.exceptions import InvalidInputError, UsageError
from tests.unit.cloud.signing import key_entry, signing_keys_bytes, write_signing_keys

NOW = "2026-12-01T00:00:00Z"
EXPIRED_AT = "2026-11-15T00:00:00Z"


def _decide(source: SigningKeysSource, stage: Stage, now: str) -> SigningKeysFile:
    return signing_keys_for_a_run(source, stage, now, environ={}, api_url="https://api.example.test/v1")


def _source(path: Path | None) -> SigningKeysSource:
    return SigningKeysSource(path, option_offered=False)


def _given(tmp_path: Path, content: bytes) -> SigningKeysSource:
    return _source(write_signing_keys(tmp_path / "keys", content))


def test_a_file_inside_the_repository_is_a_usage_error_even_outside_ci(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = tmp_path / "repository"
    repository.mkdir(mode=0o700)
    subprocess.run(["git", "init", "--quiet", str(repository)], check=True)
    monkeypatch.chdir(repository)
    path = write_signing_keys(repository / "keys", signing_keys_bytes())
    with pytest.raises(UsageError, match="inside the git repository"):
        _decide(_source(path), Stage.PLAN, NOW)


def test_a_file_the_contract_refuses_is_an_invalid_input(tmp_path: Path) -> None:
    with pytest.raises(InvalidInputError, match="not a signing keys file"):
        _decide(_given(tmp_path, b"{}"), Stage.PLAN, NOW)


@pytest.mark.parametrize("stage", [Stage.PLAN, Stage.PRE_DEPLOY])
def test_an_expired_file_stops_a_stage_before_the_change_is_applied(stage: Stage, tmp_path: Path) -> None:
    source = _given(tmp_path, signing_keys_bytes(expires_at=EXPIRED_AT))
    with pytest.raises(InvalidInputError, match=f"expired at {EXPIRED_AT}"):
        _decide(source, stage, NOW)


@pytest.mark.parametrize("stage", [Stage.POST_DEPLOY, Stage.POST_VERIFY])
def test_an_expired_file_only_warns_once_the_change_is_applied(
    stage: Stage, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = _given(tmp_path, signing_keys_bytes(expires_at=EXPIRED_AT))
    assert _decide(source, stage, NOW).expires_at == EXPIRED_AT
    shown = " ".join(capsys.readouterr().err.split())
    assert shown.startswith("Warning:") and f"expired at {EXPIRED_AT}" in shown


def test_a_file_with_no_key_that_can_verify_is_an_invalid_input(tmp_path: Path) -> None:
    source = _given(tmp_path, signing_keys_bytes([key_entry(status="revoked")]))
    with pytest.raises(InvalidInputError, match="lists no key that can verify assertion bundles"):
        _decide(source, Stage.PLAN, NOW)


def test_a_retired_key_still_verifies(tmp_path: Path) -> None:
    source = _given(tmp_path, signing_keys_bytes([key_entry(status="retired")]))
    assert _decide(source, Stage.PLAN, NOW).keys
