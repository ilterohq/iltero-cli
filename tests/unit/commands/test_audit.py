"""``iltero audit package``: its exit codes, what it leaves behind, and the command it suggests."""

from __future__ import annotations

import io
import json
import os
import shlex
import sys
import tarfile
from collections import namedtuple
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.vectors import kept_files_of

from iltero import cli
from iltero.assurance.car.audit_package import read, verify
from iltero.core import archive as archive_module
from iltero.core.exceptions import RecordNotSavedError
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.car.audit_package.packages import (
    ARCHIVES,
    NO_RUN_LIST,
    RECORD,
    SAMPLE_RUN,
    archive_cases,
    archive_with_statement,
    run_cli,
    signed_package,
    throwaway_keys,
    trust_these_keys,
    vector_trust,
    verify_argv,
)
from tests.unit.cloud.signing import write_signing_keys

SAMPLE = ARCHIVES / "a_package_with_its_files.tar.gz"
CASES = archive_cases()


def _scratch_runs(tmp_path: Path) -> list[str]:
    folder = tmp_path / "scratch" / "runs"
    return sorted(path.name for path in folder.iterdir()) if folder.exists() else []


def test_an_accepted_package_exits_0(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))
    code, _, err = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, SAMPLE))
    assert (code, err) == (NO_RUN_LIST, "")


def test_a_path_that_does_not_exist_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, tmp_path / "missing.tar.gz"))
    assert code == ExitCode.USAGE_ERROR


def test_a_folder_instead_of_a_file_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, tmp_path))
    assert code == ExitCode.USAGE_ERROR


def test_a_scratch_folder_inside_the_working_tree_exits_2_unless_it_is_allowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))
    monkeypatch.chdir(tmp_path)
    refused = ["--scratch-dir", str(tmp_path / "inside"), "audit", "package", str(SAMPLE)]
    code, _, err = run_cli(monkeypatch, capsys, *refused)
    assert code == ExitCode.USAGE_ERROR and "--allow-scratch-in-working-tree" in err
    code, _, _ = run_cli(monkeypatch, capsys, "--allow-scratch-in-working-tree", *refused)
    assert code == NO_RUN_LIST


def test_a_package_given_as_a_link_exits_5(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))
    link = tmp_path / "link.tar.gz"
    os.symlink(SAMPLE, link)
    code, _, err = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, link))
    assert code == ExitCode.INVALID_INPUT and "is a link" in err


def test_a_file_that_is_not_an_audit_package_statement_exits_5(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))
    archive = archive_with_statement(tmp_path / "statement.tar.gz", b"not json")
    code, out, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, archive))
    assert (code, out) == (ExitCode.INVALID_INPUT, "")


def test_a_signing_keys_file_the_contract_refuses_exits_5_before_anything_is_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write_signing_keys(tmp_path / "keys", b"not a signing keys file")
    code, out, err = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, SAMPLE, "--signing-keys-file", str(path)))
    assert code == ExitCode.INVALID_INPUT and out == ""
    assert "not a signing keys file" in err
    assert not (tmp_path / "scratch").exists()


@pytest.mark.parametrize("options", [[], ["--unsigned"]])
def test_an_audit_package_with_no_signing_keys_file_is_a_usage_error_before_anything_is_written(
    options: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, SAMPLE, *options))
    assert code == ExitCode.USAGE_ERROR and out == ""
    assert "--signing-keys-file or ILTERO_SIGNING_KEYS_FILE" in " ".join(err.split())
    assert not (tmp_path / "scratch").exists()


def test_a_scratch_folder_with_too_little_room_exits_7(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))
    usage = namedtuple("usage", "total used free")  # noqa: PYI024 - the shape shutil.disk_usage returns
    monkeypatch.setattr(read.shutil, "disk_usage", lambda path: usage(10, 10, 0))
    code, out, err = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, SAMPLE))
    assert (code, out) == (ExitCode.RECORD_NOT_SAVED, "")
    assert "--scratch-dir" in err


class _ClosedStdout(io.StringIO):
    def write(self, text: str) -> int:
        raise BrokenPipeError

    def flush(self) -> None:
        raise BrokenPipeError


def test_a_stdout_that_closes_exits_7_and_says_so_on_stderr(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))
    monkeypatch.setattr(sys, "argv", ["iltero", *verify_argv(tmp_path, SAMPLE, "--format", "json")])
    monkeypatch.setattr(sys, "stdout", _ClosedStdout())
    code = cli._run()
    assert code == ExitCode.RECORD_NOT_SAVED
    assert "The output stream closed" in capsys.readouterr().err


def test_a_statement_signed_by_a_key_that_is_not_trusted_exits_9(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust("audit_package_key_not_held"))
    code, out, err = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, SAMPLE))
    assert (code, out) == (ExitCode.INTEGRITY_FAILED, "")
    assert "The signature of this audit package was not checked" in " ".join(err.split())


def test_an_archive_refused_after_its_statement_verified_exits_9_and_prints_nothing_about_its_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))
    code, out, err = run_cli(
        monkeypatch, capsys, *verify_argv(tmp_path, ARCHIVES / "file_with_other_bytes_than_listed.tar.gz")
    )
    assert (code, out) == (ExitCode.INTEGRITY_FAILED, "")
    assert "is not the one the audit package lists" in err
    assert "server-file" not in err and "runs/" not in err


def test_missing_files_are_listed_on_stderr_in_the_statement_s_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))
    case = next(case for case in CASES if case["name"] == "two_listed_files_are_left_out")
    code, out, err = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, ARCHIVES / case["archive"]))
    listed = [f"{f['path']} {f['digest']} {f['size']}" for f in case["missing"]["files"]]
    assert (code, out) == (ExitCode.INTEGRITY_FAILED, "")
    assert len(listed) == 2
    assert [line for line in err.splitlines() if line.startswith(("server-file", "runs/"))] == listed


def test_a_refused_package_is_one_json_document_with_its_reason_and_missing_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))
    case = next(case for case in CASES if case["name"] == "a_listed_file_is_left_out")
    code, out, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, ARCHIVES / case["archive"], "--format", "json"))
    refusal = json.loads(out)["refusal"]
    assert code == ExitCode.INTEGRITY_FAILED
    assert refusal == {
        "reason": "listed_file_missing",
        "message": "the audit package lists a file the archive does not hold",
        "read_as": "signed",
        "missing_files": case["missing"]["files"],
    }


def test_an_unexpected_exception_exits_4(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))

    def fail(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("something nobody expected")

    monkeypatch.setattr(verify, "check_runs", fail)
    code, out, err = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, SAMPLE))
    assert (code, out) == (ExitCode.EVALUATOR_ERROR, "")
    assert "unexpected error" in err and "something nobody expected" not in err


ACCEPTED = [case for case in CASES if "refused" not in case]
# The package accepted after its key was revoked, whose run statement that revoked key signed.
RUN_STATEMENT_KEY_REVOKED_CASE = "a_package_issued_again_for_a_revoked_key_with_its_files"
REFUSED = [case for case in CASES if "refused" in case]


@pytest.mark.parametrize("case", ACCEPTED, ids=lambda case: case["name"])
def test_an_accepted_archive_vector_is_accepted_and_has_no_run_list(
    case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust(case["trust_set"]))
    code, out, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, ARCHIVES / case["archive"]))
    if case["name"] == RUN_STATEMENT_KEY_REVOKED_CASE:
        # The one key of the server signed the run statement too, so its revocation refuses the run.
        assert code == ExitCode.INTEGRITY_FAILED and "The run statement is refused (key_revoked)" in out
    else:
        assert code == NO_RUN_LIST


@pytest.mark.parametrize("case", REFUSED, ids=lambda case: f"{case['refused']['reason']}-{case['name']}")
def test_a_refused_archive_vector_exits_9_and_its_json_names_the_reason(
    case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust(case["trust_set"]))
    code, out, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, ARCHIVES / case["archive"], "--format", "json"))
    assert code == 9
    assert json.loads(out)["refusal"]["reason"] == case["refused"]["reason"]


def test_a_file_that_is_not_gzip_exits_9(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))
    plain = tmp_path / "plain.tar.gz"
    plain.write_bytes(b"this is not a gzip archive")
    code, out, err = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, plain))
    assert (code, out) == (9, "")
    assert "archive" in err


@pytest.mark.parametrize(
    ("limit", "reason"),
    [("MAX_AUDIT_PACKAGE_FILES", read.TOO_MANY_FILES), ("MAX_AUDIT_PACKAGE_UNPACKED_BYTES", read.TOO_MANY_BYTES)],
)
def test_a_package_the_cli_cannot_unpack_prints_its_refusal_document_and_exits_9(
    limit: str, reason: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path)
    monkeypatch.setattr(read, limit, 1)
    code, out, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, package.archive, "--format", "json"))
    document = json.loads(out)
    assert code == ExitCode.INTEGRITY_FAILED
    assert document["refusal"]["reason"] == reason and document["refusal"]["missing_files"] == []


def test_the_scratch_files_are_removed_when_the_command_ends_with_a_result_and_with_a_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))
    run_cli(monkeypatch, capsys, *verify_argv(tmp_path, SAMPLE))
    assert _scratch_runs(tmp_path) == []
    run_cli(monkeypatch, capsys, *verify_argv(tmp_path, ARCHIVES / "file_with_other_bytes_than_listed.tar.gz"))
    assert _scratch_runs(tmp_path) == []


def test_the_scratch_files_are_removed_when_the_check_fails_unexpectedly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))

    def fail(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("stop")

    monkeypatch.setattr(verify, "check_runs", fail)
    run_cli(monkeypatch, capsys, *verify_argv(tmp_path, SAMPLE))
    assert _scratch_runs(tmp_path) == []


def test_the_record_verify_command_the_package_suggests_finishes_the_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Extract the package, place the files its record cites, and run the command the output gives."""
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path, cited_files=False)
    code, out, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, package.archive))
    assert code == NO_RUN_LIST
    flat = " ".join(out.split())
    command = flat.split("to finish the check. ", 1)[1].split(" also makes those comparisons", 1)[0]
    assert command.startswith("iltero record verify ")
    folder = tmp_path / "extracted"
    folder.mkdir()
    with tarfile.open(package.archive) as archive:
        archive.extractall(folder, filter="data")
    for path, data in kept_files_of(RECORD).items():
        target = folder / "runs" / SAMPLE_RUN / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    monkeypatch.chdir(folder)
    argv = shlex.split(command)[1:]
    code, out, err = run_cli(monkeypatch, capsys, *argv)
    assert code == ExitCode.OK, err
    assert "Policy-enforced" in out


def _keys_file(folder: Path) -> Path:
    """A signing keys file the command is given. The test's reader decides which keys it lists."""
    return write_signing_keys(folder, b"read by the replaced reader")


def test_the_suggested_command_carries_the_signing_keys_file_the_command_was_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path, cited_files=False)
    keys_file = _keys_file(tmp_path / "keys")
    argv = verify_argv(tmp_path, package.archive, "--signing-keys-file", str(keys_file))
    _, out, _ = run_cli(monkeypatch, capsys, *argv)
    assert f"--signing-keys-file {shlex.quote(str(keys_file))} runs/{SAMPLE_RUN}/units/root" in out


def test_the_suggested_command_names_an_signing_keys_file_given_as_a_relative_path_by_its_absolute_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path, cited_files=False)
    keys_file = _keys_file(tmp_path / "keys")
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    relative = f"../keys/{keys_file.name}"
    _, out, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, package.archive, "--signing-keys-file", relative))
    assert f"--signing-keys-file {shlex.quote(os.path.abspath(keys_file))} " in out
    assert f"--signing-keys-file {relative} " not in out


def test_a_folder_that_cannot_be_made_exits_7_and_names_no_scratch_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path)

    def failing(path: Path, *, base: Path) -> None:
        raise RecordNotSavedError(f"cannot create {path}: Permission denied")

    monkeypatch.setattr(archive_module, "secure_mkdir", failing)
    code, out, err = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, package.archive))
    assert (code, out) == (ExitCode.RECORD_NOT_SAVED, "")
    assert "Permission denied" in err
    assert str(tmp_path / "scratch") not in err and "audit-package-" not in err
