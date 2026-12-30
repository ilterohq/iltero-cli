"""``iltero storage fetch`` and the signing keys file: a package needs one, and a record does not use one."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.car.audit_package.packages import run_cli, signed_package
from tests.unit.assurance.car.storage_fetch.readers import MemoryReader
from tests.unit.commands.test_storage import _argv, _record, reader

__all__ = ["reader"]


def test_a_package_with_no_signing_keys_file_is_a_usage_error_and_reads_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], reader: MemoryReader
) -> None:
    package = signed_package(tmp_path, cited_files=False).archive
    monkeypatch.delenv("ILTERO_SIGNING_KEYS_FILE", raising=False)
    code, _, err = run_cli(monkeypatch, capsys, *_argv(tmp_path, "--package", str(package)))
    assert (code, reader.asked) == (ExitCode.USAGE_ERROR, [])
    assert "ILTERO_SIGNING_KEYS_FILE" in err


def test_a_record_needs_no_signing_keys_file_and_the_output_says_none_was_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], reader: MemoryReader
) -> None:
    monkeypatch.delenv("ILTERO_SIGNING_KEYS_FILE")
    argv = _argv(tmp_path, "--record", str(_record(tmp_path)), "--format", "json")
    code, out, _ = run_cli(monkeypatch, capsys, *argv)
    assert code == 0
    assert json.loads(out)["signing_keys_file"] is None


def test_a_record_says_a_given_signing_keys_file_is_not_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], reader: MemoryReader
) -> None:
    code, out, _ = run_cli(monkeypatch, capsys, *_argv(tmp_path, "--record", str(_record(tmp_path))))
    assert code == 0
    assert "Signing keys file: given, not used" in out
    assert "issued at" not in out and "expiry date" not in out
