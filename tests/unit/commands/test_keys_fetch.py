"""``iltero keys fetch``: the linked server's signing keys file, written as received to a new private file."""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner, Result

from iltero.cli import app
from iltero.core.exceptions import IlteroError
from iltero.core.exit_codes import ExitCode
from tests.conftest import git_project
from tests.signing_keys_server import KeysServer, keys_answer
from tests.unit.cloud.conftest import API_URL
from tests.unit.cloud.signing import signing_keys_bytes

runner = CliRunner()
POSIX_ONLY = pytest.mark.skipif(sys.platform == "win32", reason="file modes are POSIX")


@pytest.fixture
def server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> KeysServer:
    """A linked project, the address of its server, a folder to write to, and the server."""
    monkeypatch.delenv("ILTERO_SIGNING_KEYS_FILE", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.chdir(git_project(tmp_path / "project", linked=True))
    monkeypatch.setenv("ILTERO_API_URL", API_URL)
    (tmp_path / "keys").mkdir(mode=0o700)
    return KeysServer(monkeypatch)


def _fetch(path: Path, *extra: str) -> tuple[int, str, Result]:
    result = runner.invoke(app, ["keys", "fetch", "--file", str(path), *extra])
    if isinstance(result.exception, IlteroError):
        return int(result.exception.code), result.exception.message, result
    return result.exit_code, result.output, result


def test_the_bytes_received_are_written_to_a_private_file(server: KeysServer, tmp_path: Path) -> None:
    path = tmp_path / "keys" / "signing-keys.json"
    code, output, result = _fetch(path, "--format", "json")
    assert code == ExitCode.OK, output
    assert path.read_bytes() == signing_keys_bytes()
    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    document = json.loads(result.stdout)
    assert document["path"] == str(path.resolve()) and document["downloaded_from"] == API_URL
    assert set(document) >= {"server", "operator", "issued_at", "expires_at", "digest"}
    assert os.listdir(path.parent) == ["signing-keys.json"]


def test_the_text_output_names_the_server_operator_dates_digest_and_path(server: KeysServer, tmp_path: Path) -> None:
    code, output, _ = _fetch(tmp_path / "keys" / "k.json")
    assert code == ExitCode.OK, output
    for label in ("Server", "Operator", "Issued at", "Expires at", "Digest", "Downloaded from", "k.json"):
        assert label in output


def test_an_expired_file_is_written_and_said_to_have_expired(
    server: KeysServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    KeysServer(monkeypatch, keys_answer(signing_keys_bytes(expires_at="2026-11-15T00:00:00Z")))
    path = tmp_path / "keys" / "k.json"
    code, output, _ = _fetch(path)
    assert code == ExitCode.OK and path.exists()
    said = " ".join(output.split())
    assert "expired at 2026-11-15T00:00:00Z. Ask the server's operator to publish a current file." in said


def test_a_path_that_exists_is_left_alone_and_no_request_is_made(server: KeysServer, tmp_path: Path) -> None:
    path = tmp_path / "keys" / "k.json"
    path.write_text("mine")
    code, output, _ = _fetch(path)
    assert code == ExitCode.USAGE_ERROR and "already exists" in output
    assert path.read_text() == "mine" and server.requests == []


def test_a_missing_folder_is_refused_before_any_request(server: KeysServer, tmp_path: Path) -> None:
    code, output, _ = _fetch(tmp_path / "nowhere" / "k.json")
    assert code == ExitCode.USAGE_ERROR and "folder does not exist" in output and server.requests == []


@POSIX_ONLY
def test_a_folder_others_can_write_to_is_refused(server: KeysServer, tmp_path: Path) -> None:
    folder = tmp_path / "keys"
    folder.chmod(0o777)
    code, output, _ = _fetch(folder / "k.json")
    assert code == ExitCode.USAGE_ERROR and "another user could replace" in output and server.requests == []


def test_a_path_inside_the_repository_is_refused_in_ci(server: KeysServer, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    code, output, _ = _fetch(Path.cwd() / "k.json")
    assert code == ExitCode.USAGE_ERROR and "inside the git repository" in output and server.requests == []


@pytest.mark.parametrize(
    ("name", "value", "words"),
    [
        ("ILTERO_SIGNING_KEYS_FILE", "", "set but empty"),
        ("ILTERO_API_URL", "", "ILTERO_API_URL is not set"),
        ("ILTERO_API_URL", "https://other.example.test/v1", "is linked to"),
    ],
    ids=["empty setting", "no address", "another server"],
)
def test_a_bad_setting_is_a_usage_error_with_no_request(
    name: str, value: str, words: str, server: KeysServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(name, value)
    code, output, _ = _fetch(tmp_path / "keys" / "k.json")
    assert code == ExitCode.USAGE_ERROR and words in output and server.requests == []


def test_a_project_that_is_not_linked_is_a_usage_error(
    server: KeysServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(git_project(tmp_path / "unlinked"))
    code, output, _ = _fetch(tmp_path / "keys" / "k.json")
    assert code == ExitCode.USAGE_ERROR and "requires a server" in output and server.requests == []


def test_a_file_that_appears_during_the_download_is_not_overwritten(
    server: KeysServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "keys" / "k.json"
    link = os.link

    def late(source: str, target: Path) -> None:
        path.write_text("another")
        link(source, target)

    monkeypatch.setattr(os, "link", late)
    code, output, _ = _fetch(path)
    assert code == ExitCode.RECORD_NOT_SAVED and "already exists" in output
    assert path.read_text() == "another" and os.listdir(path.parent) == ["k.json"]


def test_a_write_that_fails_leaves_nothing(server: KeysServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(source: str, target: Path) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "link", fail)
    path = tmp_path / "keys" / "k.json"
    code, output, _ = _fetch(path)
    assert code == ExitCode.RECORD_NOT_SAVED and "cannot write" in output
    assert os.listdir(path.parent) == []


def test_a_server_with_no_file_exits_7_and_writes_nothing(
    server: KeysServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    KeysServer(monkeypatch, keys_answer(b"{}", 404))
    path = tmp_path / "keys" / "k.json"
    code, _, _ = _fetch(path)
    assert code == ExitCode.RECORD_NOT_SAVED and not path.exists()


def test_an_answer_that_is_no_keys_file_exits_4_and_writes_nothing(
    server: KeysServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    KeysServer(monkeypatch, keys_answer(b"{}"))
    path = tmp_path / "keys" / "k.json"
    code, _, _ = _fetch(path)
    assert code == ExitCode.EVALUATOR_ERROR and not path.exists()


def test_a_path_outside_the_repository_is_written_in_ci(
    server: KeysServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    code, output, _ = _fetch(tmp_path / "keys" / "k.json")
    assert code == ExitCode.OK, output
