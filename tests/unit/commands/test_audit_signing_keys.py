"""The signing keys file in ``iltero audit``, ``storage fetch`` and ``image admission check``: what is needed, what is
said of a key the file does not list, and what every output names."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.statement.envelope import read_envelope
from iltero_schemas.trust import SigningKey, read_signing_keys_file
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_reports import vector_reader_signing_keys_file
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys
from iltero_schemas.vectors.vector_signing_keys import SERVER_KEY_ID
from typer.testing import CliRunner

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.car.audit_package import unit_checks
from iltero.assurance.car.audit_package.signing_keys_report import (
    signature_not_checked,
    signing_keys_file_json,
)
from iltero.assurance.car.audit_package.unit_checks import (
    CURRENT_SIGNING_KEYS_FILE,
    GIVE_BOTH,
    THEN_RUN,
    UnitContext,
)
from iltero.assurance.car.signer import reported, signing_keys_file_notes
from iltero.assurance.car.storage_fetch.inputs import _held_run
from iltero.cli import app
from iltero.cloud.session import signing_keys_for_a_run
from iltero.core.exceptions import IlteroError, IntegrityError, InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import give_signing_keys_file, trust_keys
from tests.unit.assurance.car.audit_package.packages import (
    RECORD,
    run_cli,
    signed_package,
    throwaway_keys,
    trust_these_keys,
    verify_argv,
)
from tests.unit.assurance.car.audit_package.population_cases import CASES, case_files, run_case
from tests.unit.assurance.car.run_list.vectors import (
    CHAIN_CASES,
    case_file,
    cases_of,
    record_folder,
    run_list_trust,
    run_runs,
    write_envelope,
)
from tests.unit.cloud.signing import signing_keys_bytes, write_signing_keys
from tests.unit.commands.image.test_image_admission import CASES as ADMISSION
from tests.unit.commands.image.test_image_admission import TRUST_SETS, case_argv

_RUN_LIST = cases_of("run_lists_valid")[0]
_STATEMENT = next(each.name for each in sorted((Path(str(VECTORS)) / "run_statements" / "iac").glob("*.json")))
_LAPSED = "2026-11-15T00:00:00Z"
# The key the vector records' served bundles are signed with.
_BUNDLE_KEY_ID = "dev-signing-key-vectors"


def _without(keys: Mapping[str, SigningKey], absent: str) -> dict[str, SigningKey]:
    return {key_id: key for key_id, key in keys.items() if key_id != absent}


def _flat(text: str) -> str:
    return " ".join(text.split())


def _not_listed(document: str) -> str:
    return f"The signature of this {document} was not checked, because the signing keys file given for "


def _no_claim_of_failure(text: str) -> None:
    for words in ("does not hold", "failed", "does not verify", "differs"):
        assert words not in text


@pytest.mark.parametrize("output_format", ["text", "json"])
def test_a_package_signed_by_a_key_the_file_does_not_list_says_the_signature_was_not_checked(
    output_format: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, run_statement_vector_keys())
    package = signed_package(tmp_path)
    argv = verify_argv(tmp_path, package.archive, "--format", output_format)
    code, out, err = run_cli(monkeypatch, capsys, *argv)
    assert code == ExitCode.INTEGRITY_FAILED
    if output_format == "json":
        document = json.loads(out)
        assert document["refusal"]["reason"] == "key_not_trusted"
        assert document["signing_keys_file"]["server"] == "development"
        shown = document["refusal"]["message"]
    else:
        shown = _flat(err)
        assert "Signing keys file: The file given is for the server development" in shown
    assert _not_listed("audit package") in shown
    assert "does not list key dev-throwaway-audit-packages" in shown
    assert "digest sha256:" in shown and "issued at " in shown
    _no_claim_of_failure(shown)


def test_a_run_statement_signed_by_a_key_the_file_does_not_list_is_not_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, _without(throwaway_keys(), SERVER_KEY_ID))
    package = signed_package(tmp_path)
    code, out, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, package.archive, "--format", "json"))
    (run,) = json.loads(out)["runs"]
    assert code == ExitCode.INTEGRITY_FAILED
    assert run["refusal"]["reason"] == "key_not_trusted"
    assert _not_listed("run statement") in run["refusal"]["message"]
    assert run["folder_holds"] is None
    _no_claim_of_failure(run["refusal"]["message"])
    _, text, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, package.archive))
    assert "The run statement was not checked (key_not_trusted)" in _flat(text)


def test_a_run_list_signed_by_a_key_the_file_does_not_list_is_not_checked(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, _without(run_list_trust(_RUN_LIST["trust_set"]), SERVER_KEY_ID))
    code, out, _ = run_runs(monkeypatch, capsys, str(case_file(_RUN_LIST["file"])), "--format", "json")
    document = json.loads(out)
    (listed,) = document["run_lists"]
    assert code == ExitCode.INTEGRITY_FAILED
    assert listed["refusal"]["reason"] == "key_not_trusted"
    assert _not_listed("run list") in listed["refusal"]["message"]
    assert document["signing_keys_file"]["digest"].startswith("sha256:")
    assert set(document["checked_by"]) == {"cli_version", "contract_version", "checked_at"}
    _, text, _ = run_runs(monkeypatch, capsys, str(case_file(_RUN_LIST["file"])))
    assert "Signing keys file: The file given is for the server" in _flat(text)
    assert "was not checked (key_not_trusted)" in _flat(text) and "is refused" not in _flat(text)


def test_a_run_statement_given_to_audit_runs_with_an_unlisted_key_is_not_checked(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, _without(run_list_trust(_RUN_LIST["trust_set"]), SERVER_KEY_ID))
    statement = Path(str(VECTORS)) / "run_statements" / RECORD
    argv = [str(case_file(_RUN_LIST["file"])), "--run-statement", str(statement), "--format", "json"]
    code, out, _ = run_runs(monkeypatch, capsys, *argv)
    (refused,) = json.loads(out)["refused_inputs"]
    assert code == ExitCode.INTEGRITY_FAILED
    assert refused["reason"] == "key_not_trusted"
    assert _not_listed("run statement") in refused["message"]
    _, text, _ = run_runs(monkeypatch, capsys, *argv[:-2])
    assert "was not checked (key_not_trusted)" in _flat(text) and "is refused" not in _flat(text)


def test_a_record_given_to_audit_runs_with_an_unlisted_bundle_key_is_refused_and_not_said_to_fail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = next(each for each in CHAIN_CASES if each["records"])
    trust_these_keys(monkeypatch, _without(run_list_trust(case["trust_set"]), _BUNDLE_KEY_ID))
    unit = record_folder(tmp_path, case["records"][0])
    lists = [write_envelope(tmp_path, f"list-{i}.json", each) for i, each in enumerate(case["run_lists"])]
    code, out, _ = run_runs(monkeypatch, capsys, *map(str, lists), "--record", str(unit), "--format", "json")
    (refused,) = json.loads(out)["refused_inputs"]
    assert code == ExitCode.INTEGRITY_FAILED
    assert "The signature of an assertion bundle the server sent was not checked" in refused["message"]
    assert refused["message"].endswith("The record was not compared with a run list.")
    _no_claim_of_failure(refused["message"])


@pytest.mark.parametrize("unsigned", [[], ["--unsigned"]], ids=["signed", "unsigned"])
def test_audit_package_with_no_file_reads_nothing_and_exits_2(
    unsigned: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = tmp_path / "package.tar.gz"
    package.write_bytes(b"not an archive")
    code, out, err = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, package, *unsigned))
    assert (code, out) == (ExitCode.USAGE_ERROR, "")
    assert "--signing-keys-file or ILTERO_SIGNING_KEYS_FILE" in _flat(err)
    assert not (tmp_path / "scratch").exists()


def test_storage_fetch_of_a_package_with_no_file_exits_2_before_storage_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = tmp_path / "package.tar.gz"
    package.write_bytes(b"not an archive")
    argv = ["storage", "fetch", "--from", "s3://bucket/kept/", "--out", str(tmp_path / "out"), "--package"]
    code, out, err = run_cli(monkeypatch, capsys, *argv, str(package))
    assert (code, out) == (ExitCode.USAGE_ERROR, "")
    assert "--signing-keys-file or ILTERO_SIGNING_KEYS_FILE" in _flat(err)
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("given_by", ["option", "setting"])
@pytest.mark.parametrize("command", ["package", "runs"])
def test_a_file_that_is_refused_exits_5_however_it_is_given(
    command: str, given_by: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    refused = write_signing_keys(tmp_path / "keys", b"{}")
    options = ["--signing-keys-file", str(refused)] if given_by == "option" else []
    if given_by == "setting":
        monkeypatch.setenv("ILTERO_SIGNING_KEYS_FILE", str(refused))
    given = tmp_path / "given"
    given.write_bytes(b"not read")
    if command == "package":
        code, out, err = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, given, *options))
    else:
        code, out, err = run_runs(monkeypatch, capsys, str(given), *options)
    assert (code, out) == (ExitCode.INVALID_INPUT, "")
    assert "not a signing keys file this CLI accepts" in _flat(err)


def test_audit_runs_goes_on_with_an_expired_file_and_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    keys = run_list_trust(_RUN_LIST["trust_set"])
    file = trust_keys(monkeypatch, keys)
    lapsed = replace(file, expires_at=_LAPSED)
    monkeypatch.setattr("iltero.assurance.bundle.signing_keys.read_given_file", lambda data: lapsed)
    code, out, _ = run_runs(monkeypatch, capsys, str(case_file(_RUN_LIST["file"])), "--format", "json")
    document = json.loads(out)
    assert code == ExitCode.OK
    assert document["signing_keys_file"]["expires_at"] == _LAPSED
    assert any(f"expired at {_LAPSED}" in note for note in document["signing_keys_file_notes"])
    _, text, _ = run_runs(monkeypatch, capsys, str(case_file(_RUN_LIST["file"])))
    assert f"expired at {_LAPSED}" in _flat(text)


def test_the_notes_on_a_file_s_age() -> None:
    assert signing_keys_file_json(None) is None
    assert signing_keys_file_notes(None, checked_at=_LAPSED, signed_at=[], signature_verified=False) == []
    file = reported(read_signing_keys_file(signing_keys_bytes(), development=False))
    notes = signing_keys_file_notes(
        file, checked_at="2027-01-01T00:00:00Z", signed_at=["2027-01-01T00:00:00Z"], signature_verified=True
    )
    assert "no expiry date" in notes[0]
    assert "before a document it checks was signed" in notes[1]
    assert (
        signing_keys_file_notes(file, checked_at="2027-01-01T00:00:00Z", signed_at=[], signature_verified=False) == []
    )


_KEY_NOT_HELD_CASE = "a_record_whose_bundle_names_a_key_the_signing_keys_file_does_not_list"


def test_a_unit_whose_bundle_key_is_not_listed_could_not_be_decided(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = next(each for each in CASES if each["name"] == _KEY_NOT_HELD_CASE)
    code, document, out = run_case(case, tmp_path, monkeypatch, capsys)
    (run,) = document["runs"]
    (unit,) = run["units"]
    assert code == ExitCode.INTEGRITY_FAILED
    assert (unit["state"], unit["differences_from_statement"]) == ("could_not_decide", [])
    assert run["folder_holds"] is True
    (tmp_path / "again").mkdir()
    files = case_files(case, tmp_path / "again", monkeypatch)
    argv = verify_argv(tmp_path / "again", files.archive, "--cited-files", str(files.given))
    code, text, _ = run_cli(monkeypatch, capsys, *argv)
    assert code == ExitCode.INTEGRITY_FAILED
    assert "This record could not be decided, because something needed to check it was not given." in _flat(text)
    for words in ("This record does not verify", "This record differs", "differs from its run statement"):
        assert words not in _flat(text)


def test_storage_fetch_refuses_a_run_with_a_record_that_could_not_be_decided() -> None:
    unit = SimpleNamespace(folder="root", state="could_not_decide")
    run = SimpleNamespace(folder="run-1", statement=object(), signer=object(), refusal=None, problems=(), units=(unit,))
    with pytest.raises(IntegrityError, match="could not be decided .unit root., so nothing was fetched") as raised:
        _held_run(cast(Any, run))
    _no_claim_of_failure(raised.value.message)


def test_an_admission_names_the_signing_keys_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    case = ADMISSION["admitted_by_the_index_digest"]
    trust_keys(monkeypatch, TRUST_SETS[case["trust_set"]])
    result = CliRunner().invoke(app, case_argv(case, tmp_path))
    assert result.exit_code == ExitCode.OK
    assert "Signing keys file" in result.stdout
    assert "server development" in _flat(result.stdout)


def test_the_help_of_admission_says_what_a_non_zero_exit_means() -> None:
    result = CliRunner().invoke(app, ["image", "admission", "check", "--help"], env={"COLUMNS": "200"})
    assert 'Every non-zero exit means "not admitted".' in _flat(result.stdout)


def test_a_file_that_expires_between_pre_deploy_and_post_deploy(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write_signing_keys(tmp_path / "keys", signing_keys_bytes(expires_at=_LAPSED))
    source = SigningKeysSource(path, option_offered=False)
    assert (
        signing_keys_for_a_run(
            source, Stage.PRE_DEPLOY, "2026-11-14T00:00:00Z", environ={}, api_url="https://api.example.test/v1"
        ).expires_at
        == _LAPSED
    )
    assert capsys.readouterr().err == ""
    later = SigningKeysSource(path, option_offered=False)
    assert signing_keys_for_a_run(
        later, Stage.POST_DEPLOY, "2026-11-16T00:00:00Z", environ={}, api_url="https://api.example.test/v1"
    ).keys
    assert f"expired at {_LAPSED}" in _flat(capsys.readouterr().err)


def test_storage_fetch_says_a_run_statement_was_not_checked_and_fetches_nothing(tmp_path: Path) -> None:
    """The whole sentence a package's check gives is longer than one message may be, so it is printed on its own."""
    file = read_signing_keys_file(signing_keys_bytes(), development=False)
    statement = (Path(str(VECTORS)) / "run_statements" / "iac" / _STATEMENT).read_bytes()
    said = signature_not_checked("run statement", file, read_envelope, statement)
    run = SimpleNamespace(
        folder="run-1", statement=None, signer=None, refusal=("key_not_trusted", said), problems=(), units=()
    )
    with pytest.raises(IntegrityError) as raised:
        _held_run(cast(Any, run))
    assert raised.value.message == "Run folder run-1 of the audit package: nothing was fetched."
    assert raised.value.next_steps == (said,) and len(said) > 400
    _no_claim_of_failure(said)


@pytest.mark.parametrize("command", ["audit package", "storage fetch"])
def test_a_unit_with_files_not_held_and_a_key_not_listed_could_not_be_decided(
    command: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = next(each for each in CASES if each["name"] == _KEY_NOT_HELD_CASE)
    files = case_files(case, tmp_path, monkeypatch)
    # The cited files are not given, so the package does not hold them all.
    argv = verify_argv(tmp_path, files.archive)
    if command == "storage fetch":
        keys = argv[argv.index("--signing-keys-file") + 1] if "--signing-keys-file" in argv else None
        argv = ["storage", "fetch", "--package", str(files.archive), "--from", "s3://bucket/kept/"]
        argv += ["--out", str(tmp_path / "out")] + ([] if keys is None else ["--signing-keys-file", keys])
    code, text, errors = run_cli(monkeypatch, capsys, *argv)
    said = _flat(text + errors)
    assert code == ExitCode.INTEGRITY_FAILED, said
    if command == "storage fetch":
        assert "could not be decided" in said and "nothing was fetched" in said
        return
    assert f"does not list key {_BUNDLE_KEY_ID}" in said
    assert "differs in nothing compared without its cited files" not in said
    code, document, _ = run_cli(monkeypatch, capsys, *argv, "--format", "json")
    (unit,) = json.loads(document)["runs"][0]["units"]
    assert (code, unit["state"]) == (ExitCode.INTEGRITY_FAILED, "could_not_decide")
    assert unit["files_not_held"] and f"key {_BUNDLE_KEY_ID}" in unit["problems"][0]
    assert GIVE_BOTH in unit["problems"]
    command_given = unit["record_verify_command"]
    assert command_given.startswith("iltero record verify ")
    # The file just given lacks the key, so the command asks for another one instead of naming it again.
    assert f"--signing-keys-file {CURRENT_SIGNING_KEYS_FILE} " in command_given
    assert THEN_RUN.format(command=command_given) in unit["problems"]


def test_a_unit_whose_check_did_not_finish_still_names_a_key_the_file_does_not_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def stops(context: UnitContext) -> tuple[None, IlteroError]:
        return None, InvalidInputError("the record could not be read")

    monkeypatch.setattr(unit_checks, "_verified", stops)
    case = next(each for each in CASES if each["name"] == _KEY_NOT_HELD_CASE)
    files = case_files(case, tmp_path, monkeypatch)
    code, document, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, files.archive), "--format", "json")
    (unit,) = json.loads(document)["runs"][0]["units"]
    assert (code, unit["state"]) == (ExitCode.INTEGRITY_FAILED, "check_did_not_finish")
    assert unit["problems"][0] == "the record could not be read"
    assert f"does not list key {_BUNDLE_KEY_ID}" in unit["problems"][1]


@pytest.mark.parametrize("output_format", ["text", "json"])
def test_an_admission_says_the_notes_on_the_file_s_age(
    output_format: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = ADMISSION["admitted_by_the_index_digest"]
    keys = TRUST_SETS[case["trust_set"]]
    trust_keys(monkeypatch, keys)
    early = replace(vector_reader_signing_keys_file(keys), issued_at="2020-01-01T00:00:00Z")
    give_signing_keys_file(monkeypatch, early)
    result = CliRunner().invoke(app, [*case_argv(case, tmp_path), "--format", output_format])
    assert result.exit_code == ExitCode.OK, result.output
    said = "was issued at 2020-01-01T00:00:00Z, before a document it checks was signed"
    if output_format == "json":
        assert any(said in note for note in json.loads(result.stdout)["signing_keys_file_notes"])
    else:
        assert said in _flat(result.stdout)
