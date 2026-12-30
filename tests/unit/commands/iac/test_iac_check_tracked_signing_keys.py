"""The signing keys file of a tracked ``iac check``: given or downloaded, and what a failure says.

The run's server is the fake in ``test_iac_check_tracked.py``. The signing keys file is served by
``tests/signing_keys_server.py``, and read by the CLI's own reader.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.bundle import signing_keys
from iltero.assurance.run.after_the_change import REVOKED_EARLIER_KEY, RUN_THE_STAGE_AGAIN
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_server import KeysServer, keys_answer
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.unit.cloud.conftest import runner_issues
from tests.unit.cloud.signing import KEY_ID, OTHER_KEY, key_entry, signed, signing_keys_bytes, write_signing_keys
from tests.unit.commands.iac.test_iac_check_tracked import (
    APPROVAL_LEFT_OUT_BY_POLICY,
    POST_DEPLOY,
    Tracked,
    _planned,
)

ADDRESS = "https://api.example.test/v1"
OK = (ExitCode.COVERAGE_GAP, ExitCode.OK)
_REAL_READER = signing_keys.read_given_file
OTHER_ID = "iltero-bundle-other"


def _job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], evaluator: bool
) -> Tracked:
    """A tracked job whose signing keys file is read by the CLI's own reader."""
    job = Tracked(tmp_path, monkeypatch, capsys, evaluator=evaluator)
    monkeypatch.setattr(signing_keys, "read_given_file", _REAL_READER)
    given = write_signing_keys(tmp_path / "given-keys", signing_keys_bytes())
    monkeypatch.setenv("ILTERO_SIGNING_KEYS_FILE", str(given))
    return job


@pytest.fixture
def tracked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Tracked:
    return _job(tmp_path, monkeypatch, capsys, evaluator=False)


@pytest.fixture
def evaluated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Tracked:
    """The same job with the evaluator, so the plan stage keeps the served bundle that a later stage checks."""
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    return _job(tmp_path, monkeypatch, capsys, evaluator=True)


def _downloading(monkeypatch: pytest.MonkeyPatch, *answers: httpx.Response | Exception) -> KeysServer:
    """Give no file, so the check downloads it from a server that gives ``answers``."""
    monkeypatch.delenv("ILTERO_SIGNING_KEYS_FILE")
    return KeysServer(monkeypatch, *answers)


def _document(output: str) -> dict[str, Any]:
    document, _ = json.JSONDecoder().raw_decode(output[output.index("{") :])
    return document


def _flat(output: str) -> str:
    return " ".join(output.split())


def _files(folder: Path) -> dict[str, bytes]:
    return {path.relative_to(folder).as_posix(): path.read_bytes() for path in folder.rglob("*") if path.is_file()}


def test_a_stage_with_no_file_downloads_it_and_says_which(tracked: Tracked, monkeypatch: pytest.MonkeyPatch) -> None:
    server = _downloading(monkeypatch)
    code, output = tracked.tracked("--format", "json")
    assert code in OK, output
    assert len(server.requests) == 1
    assert _document(output)["signing_keys_file"] == {"source": "downloaded", "server_address": ADDRESS}
    assert "Downloaded the signing keys file of the server" in _flat(output) and ADDRESS in output
    assert signing_keys_bytes() not in _files(tracked.tmp_path / "out").values()


def test_a_given_file_wins_and_no_download_is_asked(tracked: Tracked, monkeypatch: pytest.MonkeyPatch) -> None:
    server = KeysServer(monkeypatch)
    code, output = tracked.tracked("--format", "json")
    assert code in OK, output
    assert server.requests == []
    assert _document(output)["signing_keys_file"] == {"source": "given", "server_address": None}


@pytest.mark.parametrize(("value", "code"), [("", ExitCode.USAGE_ERROR), ("/nowhere/keys", ExitCode.INVALID_INPUT)])
def test_an_empty_setting_or_an_unusable_given_file_makes_no_request(
    value: str, code: ExitCode, tracked: Tracked, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = KeysServer(monkeypatch)
    monkeypatch.setenv("ILTERO_SIGNING_KEYS_FILE", value)
    got, output = tracked.tracked()
    assert got == code, output
    assert server.requests == [] and tracked.server.requests == []


def test_the_file_is_downloaded_before_the_identity_token_is_asked_for(
    tracked: Tracked, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked = runner_issues(monkeypatch, {"check_run_id": 1})
    _downloading(monkeypatch, keys_answer(b"{}", 404))
    code, output = tracked.tracked()
    assert code == ExitCode.RECORD_NOT_SAVED and "publishes no signing keys file" in _flat(output)
    assert asked == [] and tracked.server.requests == []
    assert "already applied" not in output


def test_a_local_run_makes_no_request(tracked: Tracked, monkeypatch: pytest.MonkeyPatch) -> None:
    server = _downloading(monkeypatch)
    code, output = tracked.local()
    assert code in OK, output
    assert server.requests == []


def test_a_given_file_inside_the_out_folder_is_refused(tracked: Tracked, monkeypatch: pytest.MonkeyPatch) -> None:
    (tracked.tmp_path / "out").mkdir(mode=0o700)
    inside = write_signing_keys(tracked.tmp_path / "out" / "keys", signing_keys_bytes())
    monkeypatch.setenv("ILTERO_SIGNING_KEYS_FILE", str(inside))
    code, output = tracked.tracked()
    assert code == ExitCode.USAGE_ERROR and "apart from records" in _flat(output)
    assert tracked.server.requests == []


@requires_opa
def test_after_the_change_the_earlier_record_is_checked_with_the_downloaded_file(
    evaluated: Tracked, monkeypatch: pytest.MonkeyPatch
) -> None:
    _planned(evaluated, **APPROVAL_LEFT_OUT_BY_POLICY)
    assert evaluated.record().stages[Stage.PLAN].execution.bundle is not None
    _downloading(monkeypatch)
    code, output = evaluated.tracked(stage=POST_DEPLOY)
    assert code in OK, output


def test_a_failed_download_after_the_change_leaves_out_as_it_was(
    tracked: Tracked, monkeypatch: pytest.MonkeyPatch
) -> None:
    _planned(tracked, **APPROVAL_LEFT_OUT_BY_POLICY)
    before = _files(tracked.tmp_path / "out")
    _downloading(monkeypatch, httpx.ConnectError("refused"))
    code, output = tracked.tracked(stage=POST_DEPLOY)
    assert code == ExitCode.RECORD_NOT_SAVED, output
    assert "could not be reached" in _flat(output) and RUN_THE_STAGE_AGAIN in _flat(output)
    assert _files(tracked.tmp_path / "out") == before


@requires_opa
def test_after_the_change_a_key_the_file_does_not_list_says_to_run_the_stage_again(
    evaluated: Tracked, monkeypatch: pytest.MonkeyPatch
) -> None:
    _planned(evaluated, **APPROVAL_LEFT_OUT_BY_POLICY)
    _downloading(monkeypatch, keys_answer(signing_keys_bytes([key_entry(OTHER_KEY, key_id=OTHER_ID)])))
    code, output = evaluated.tracked(stage=POST_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED, output
    assert "The CLI could not verify the record." in _flat(output)
    assert f"downloaded from {ADDRESS} does not list" in _flat(output)
    assert RUN_THE_STAGE_AGAIN in _flat(output)


@requires_opa
def test_after_the_change_a_revoked_earlier_key_says_the_stage_cannot_be_recorded(
    evaluated: Tracked, monkeypatch: pytest.MonkeyPatch
) -> None:
    _planned(evaluated, **APPROVAL_LEFT_OUT_BY_POLICY)
    listed = [key_entry(status="revoked"), key_entry(OTHER_KEY, key_id=OTHER_ID)]
    _downloading(monkeypatch, keys_answer(signing_keys_bytes(listed)))
    code, output = evaluated.tracked(stage=POST_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED, output
    assert f"signed by key {KEY_ID}" in _flat(output) and "lists as revoked" in _flat(output)
    assert REVOKED_EARLIER_KEY in _flat(output) and "again" not in _flat(output)
    assert "ask the server's operator what to do" in REVOKED_EARLIER_KEY
    assert "other problem" not in _flat(output)


@requires_opa
@pytest.mark.parametrize("status", ["not listed", "revoked"])
def test_after_the_change_a_new_bundle_signed_with_another_key_stops_the_stage(
    status: str, evaluated: Tracked, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The earlier record's key still verifies. Only the bundle the server serves now is signed with another one."""
    _planned(evaluated, **APPROVAL_LEFT_OUT_BY_POLICY)
    listed = [key_entry()]
    if status == "revoked":
        listed.append(key_entry(OTHER_KEY, key_id=OTHER_ID, status="revoked"))
    _downloading(monkeypatch, keys_answer(signing_keys_bytes(listed)))
    served = signed(key=OTHER_KEY, key_id=OTHER_ID)
    evaluated.serve(served.model_dump(mode="json", by_alias=True))
    pinned = {"content_digest": served.content_digest, "tarball_digest": served.tarball_digest}
    evaluated.terms["run_settings"]["bundle"] = pinned
    code, output = evaluated.tracked(stage=POST_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED, output
    said = "lists as revoked" if status == "revoked" else "does not list"
    assert f"signed by key {OTHER_ID}, which the signing keys file downloaded from {ADDRESS} {said}" in _flat(output)
    assert RUN_THE_STAGE_AGAIN in _flat(output)
