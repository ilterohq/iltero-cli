"""A signing keys source: a given file wins, and each output says where its file came from."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any, cast

import pytest
from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.bundle.signing_keys import (
    DownloadedSigningKeys,
    SigningKeysSource,
)
from iltero.assurance.run.after_the_change import ASK_BEFORE_RUNNING_AGAIN, RUN_THE_STAGE_AGAIN
from iltero.cloud import signing_keys_file
from iltero.cloud.session import signing_keys_for_a_run
from iltero.cloud.signing_keys_file import signing_keys_for_a_statement
from iltero.cloud.transport import Transport
from iltero.config.schema import PlatformConfig
from iltero.core.exceptions import IlteroError, UsageError
from tests.signing_keys_server import KeysServer, keys_answer
from tests.unit.cloud.conftest import API_URL
from tests.unit.cloud.signing import key_entry, read_entries, signing_keys_bytes, write_signing_keys

NOW = "2026-12-01T00:00:00Z"


def _downloaded() -> DownloadedSigningKeys:
    return DownloadedSigningKeys(b"", read_entries([key_entry()], development=False), API_URL)


def test_a_source_with_a_given_path_takes_no_download(tmp_path: Path) -> None:
    source = SigningKeysSource(tmp_path / "keys", option_offered=False)
    with pytest.raises(ValueError, match="takes no downloaded one"):
        source.take_download(_downloaded())


def test_a_downloaded_file_is_named_by_its_address() -> None:
    source = SigningKeysSource(None, option_offered=False)
    assert source.came_from() is None
    source.take_download(_downloaded())
    assert source.named("server") == f"downloaded from {API_URL}"
    assert source.came_from() == {"source": "downloaded", "server_address": API_URL}


@pytest.mark.parametrize("stage", [Stage.PLAN, Stage.PRE_DEPLOY, Stage.POST_DEPLOY, Stage.POST_VERIFY])
def test_only_a_stage_after_the_change_says_to_run_it_again(stage: Stage, monkeypatch: pytest.MonkeyPatch) -> None:
    KeysServer(monkeypatch, keys_answer(b"{}", 404))
    with pytest.raises(IlteroError) as caught:
        signing_keys_for_a_run(SigningKeysSource(None, option_offered=False), stage, NOW, environ={}, api_url=API_URL)
    after = stage in (Stage.POST_DEPLOY, Stage.POST_VERIFY)
    assert (caught.value.next_steps == (RUN_THE_STAGE_AGAIN,)) is after


def test_no_usable_key_after_the_change_says_to_ask_the_operator(tmp_path: Path) -> None:
    path = write_signing_keys(tmp_path / "keys", signing_keys_bytes([key_entry(status="revoked")]))
    with pytest.raises(IlteroError) as caught:
        signing_keys_for_a_run(
            SigningKeysSource(path, option_offered=False), Stage.POST_VERIFY, NOW, environ={}, api_url=API_URL
        )
    assert "lists no key that can verify" in caught.value.message
    assert caught.value.next_steps == (ASK_BEFORE_RUNNING_AGAIN,)


def test_an_empty_setting_makes_no_request(monkeypatch: pytest.MonkeyPatch) -> None:
    server = KeysServer(monkeypatch)
    with pytest.raises(UsageError, match="set but empty"):
        signing_keys_for_a_run(
            SigningKeysSource(None, option_offered=False),
            Stage.PLAN,
            NOW,
            environ={"ILTERO_SIGNING_KEYS_FILE": ""},
            api_url=API_URL,
        )
    assert server.requests == []


def test_an_expired_downloaded_file_is_named_by_its_address(monkeypatch: pytest.MonkeyPatch) -> None:
    KeysServer(monkeypatch, keys_answer(signing_keys_bytes(expires_at="2026-11-15T00:00:00Z")))
    with pytest.raises(IlteroError) as caught:
        signing_keys_for_a_run(
            SigningKeysSource(None, option_offered=False), Stage.PLAN, NOW, environ={}, api_url=API_URL
        )
    assert caught.value.message == (
        f"The signing keys file downloaded from {API_URL} expired at 2026-11-15T00:00:00Z. Ask the server's "
        "operator to publish a current file."
    )


def test_a_file_in_the_repository_is_refused_when_a_statement_is_asked_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)  # noqa: S603, S607 - a local repository
    monkeypatch.chdir(tmp_path)
    path = write_signing_keys(tmp_path / "keys", signing_keys_bytes())
    link = cast(PlatformConfig, None)
    with pytest.raises(UsageError, match="Keep the file outside the repository"):
        signing_keys_for_a_statement(SigningKeysSource(path, option_offered=False), link, {}, NOW)


def test_the_download_closes_its_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    KeysServer(monkeypatch)
    opened: list[Transport] = []
    make = signing_keys_file.Transport

    def keep(*args: Any, **kwargs: Any) -> Transport:
        opened.append(make(*args, **kwargs))
        return opened[-1]

    monkeypatch.setattr(signing_keys_file, "Transport", keep)
    signing_keys_file.fetch_signing_keys_file(API_URL, {})
    (transport,) = opened
    assert transport._client.is_closed


def test_the_words_after_a_change_say_the_apply_has_run_whether_or_not_it_succeeded() -> None:
    for words in (RUN_THE_STAGE_AGAIN, ASK_BEFORE_RUNNING_AGAIN):
        assert words.startswith("The deployment has already run, and this stage is not recorded.")
