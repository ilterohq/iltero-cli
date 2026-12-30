"""``image check`` in a tracked run when no signing keys file is given: the stage downloads the server's."""

from __future__ import annotations

from pathlib import Path

import pytest

from iltero.assurance.bundle import signing_keys
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_server import KeysServer
from tests.unit.cloud.signing import signing_keys_bytes, write_signing_keys
from tests.unit.commands.image.test_image_check_tracked import Build
from tests.unit.commands.image.test_image_deploy_tracked import IMAGE, Deployment

_REAL_READER = signing_keys.read_given_file


def _give_no_file(monkeypatch: pytest.MonkeyPatch) -> KeysServer:
    """Give no file from here on, so the next check downloads it and reads it with the CLI's own reader."""
    monkeypatch.setattr(signing_keys, "read_given_file", _REAL_READER)
    monkeypatch.delenv("ILTERO_SIGNING_KEYS_FILE")
    return KeysServer(monkeypatch)


def _said_it_downloaded(output: str) -> bool:
    return "Downloaded the signing keys file of the server" in " ".join(output.split())


def test_the_build_stage_downloads_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    build = Build(tmp_path, monkeypatch, capsys)
    server = _give_no_file(monkeypatch)
    code, output = build.check()
    assert code == ExitCode.COVERAGE_GAP, output
    assert _said_it_downloaded(output) and len(server.requests) == 1


def test_the_post_deploy_stage_downloads_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    deployment = Deployment(tmp_path, monkeypatch, capsys)
    assert deployment.pre_deploy()[0] in (ExitCode.OK, ExitCode.COVERAGE_GAP)
    server = _give_no_file(monkeypatch)
    code, output = deployment.check("post_deploy", "--image", IMAGE)
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    assert _said_it_downloaded(output) and len(server.requests) == 1


def test_a_signing_keys_file_inside_out_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    build = Build(tmp_path, monkeypatch, capsys)
    (tmp_path / "out").mkdir()
    keys = write_signing_keys(tmp_path / "out" / "keys", signing_keys_bytes())
    monkeypatch.setenv("ILTERO_SIGNING_KEYS_FILE", str(keys))
    code, output = build.check()
    said = " ".join(output.split())
    assert code == ExitCode.USAGE_ERROR and "apart from records" in said, said
