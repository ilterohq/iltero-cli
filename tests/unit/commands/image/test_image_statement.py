"""``iltero image statement``: the files to attach are written only when the server gave a statement and every record
passes, and each way it fails has its own exit code and, with ``--format json``, its reason."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner, Result

from iltero.assurance.bundle import signing_keys
from iltero.cli import app
from iltero.cloud.image import build_statement
from iltero.cloud.image.build_statement import StatementFound, StatementMissing, StatementOutcome
from iltero.cloud.transport_errors import NotStoredError, RefusedError, RetryLaterError
from iltero.core.exceptions import IlteroError
from iltero.core.exit_codes import ExitCode
from tests.conftest import PLATFORM_SECTION, git_project
from tests.image_attachment import (
    ADMITTED,
    ORGANIZATION,
    RUN_ID,
    UNIT,
    files_of,
    trust_the_keys_of,
    write_record_bytes,
    write_records,
)
from tests.signing_keys_helper import trust_keys
from tests.signing_keys_server import KeysServer, keys_answer
from tests.unit.cloud.signing import signing_keys_bytes, write_signing_keys

runner = CliRunner()
GIVEN_FILE = {"source": "given", "server_address": None}
LINKED_ORGANIZATION = PLATFORM_SECTION.split("organization_id: ")[1].split("\n")[0]


def _code(result: Result) -> int:
    return int(result.exception.code) if isinstance(result.exception, IlteroError) else result.exit_code


_REAL_READER = signing_keys.read_given_file


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A project linked to the organization the vector's run belongs to, the records ``image check`` wrote under
    ``out``, and the server's address."""
    folder = git_project(tmp_path / "project", linked=True)
    config = folder / ".iltero" / "config.yml"
    config.write_text(config.read_text().replace(LINKED_ORGANIZATION, ORGANIZATION), encoding="utf-8")
    monkeypatch.chdir(folder)
    monkeypatch.setenv("ILTERO_API_URL", "https://api.example.test/v1")
    monkeypatch.setenv("ILTERO_SCRATCH_DIR", str(tmp_path / "state"))
    # A signing keys file that lists no key, unless a test gives another.
    trust_keys(monkeypatch, {})
    return tmp_path / "out"


@pytest.fixture
def trusted(monkeypatch: pytest.MonkeyPatch) -> None:
    """Give a signing keys file that lists the development key that signed the vectors."""
    trust_the_keys_of(monkeypatch, ADMITTED)


def _serves(monkeypatch: pytest.MonkeyPatch, outcome: StatementOutcome | Exception) -> list[tuple[str, str]]:
    """Make the server's answer ``outcome`` without a connection. Returns the address and run id of each request."""
    asked: list[tuple[str, str]] = []

    def fetch(transport: object, environ: object, api_url: str, run_id: str, **kwargs: object) -> StatementOutcome:
        asked.append((api_url, run_id))
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(build_statement, "fetch_run_statement", fetch)
    return asked


def _run(out: Path, *extra: str) -> Result:
    return runner.invoke(app, ["image", "statement", "--out", str(out), *extra])


def test_the_files_are_written_when_the_server_gives_the_statement_and_every_record_passes(
    project: Path, trusted: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    given = write_records(project)
    asked = _serves(monkeypatch, StatementFound(given))
    result = _run(project, "--format", "json")
    assert result.exit_code == ExitCode.OK, result.output
    assert [run_id for _, run_id in asked] == [RUN_ID]
    document = json.loads(result.stdout)
    assert document["written"] is True
    assert document["units"] == [UNIT]
    folder = project / "attach"
    assert document["directory"] == str(folder)
    assert (folder / f"{UNIT}.record.json").read_bytes() == files_of(ADMITTED)[0]
    assert (folder / "run-statement.json").read_bytes() == given
    assert json.loads((folder / "attach.json").read_bytes())["run_id"] == RUN_ID


def test_the_text_output_names_the_run_the_units_and_the_folder(
    project: Path, trusted: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _serves(monkeypatch, StatementFound(write_records(project)))
    result = _run(project)
    assert result.exit_code == ExitCode.OK, result.output
    assert f"for run {RUN_ID}" in result.stdout
    assert str(project / "attach") in result.stdout
    assert UNIT in result.stdout


@pytest.mark.parametrize(
    "reason", ["deployment_does_not_sign", "statement_not_made", "statement_not_ready", "timed_out"]
)
def test_a_statement_the_server_does_not_give_exits_7_with_its_reason(
    reason: str, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_records(project)
    _serves(monkeypatch, StatementMissing(reason))
    result = _run(project, "--format", "json")
    assert result.exit_code == ExitCode.RECORD_NOT_SAVED
    assert json.loads(result.stdout) == {
        "written": False,
        "reason": reason,
        "exit_code": 7,
        "signing_keys_file": GIVEN_FILE,
    }
    assert not (project / "attach").exists()


def test_a_missing_statement_in_text_names_what_to_do(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    write_records(project)
    _serves(monkeypatch, StatementMissing("timed_out"))
    result = _run(project)
    assert result.exit_code == ExitCode.RECORD_NOT_SAVED
    assert "Close the run, then run this command again." in result.output


def test_a_refusal_by_the_server_exits_7_with_the_reason_refused(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_records(project)
    _serves(monkeypatch, RefusedError("The server refused the request."))
    result = _run(project, "--format", "json")
    assert result.exit_code == ExitCode.RECORD_NOT_SAVED
    assert json.loads(result.stdout) == {
        "written": False,
        "reason": "refused",
        "exit_code": 7,
        "signing_keys_file": GIVEN_FILE,
    }


def test_a_statement_the_keys_do_not_verify_exits_9_and_writes_nothing(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The file lists no key, so it does not list the development key that signed the vector.
    _serves(monkeypatch, StatementFound(write_records(project)))
    result = _run(project)
    assert _code(result) == ExitCode.INTEGRITY_FAILED
    assert isinstance(result.exception, IlteroError)
    assert "get its current signing keys file" in result.exception.message
    assert not (project / "attach").exists()


def test_a_statement_for_another_organization_than_the_link_exits_9(
    project: Path, trusted: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = Path.cwd() / ".iltero" / "config.yml"
    config.write_text(config.read_text().replace(ORGANIZATION, LINKED_ORGANIZATION), encoding="utf-8")
    _serves(monkeypatch, StatementFound(write_records(project)))
    result = _run(project)
    assert _code(result) == ExitCode.INTEGRITY_FAILED
    assert not (project / "attach").exists()


def test_a_run_that_did_not_end_closed_exits_9(project: Path, trusted: None, monkeypatch: pytest.MonkeyPatch) -> None:
    trust_the_keys_of(monkeypatch, "run_abandoned")
    _serves(monkeypatch, StatementFound(write_records(project, "run_abandoned")))
    assert _code(_run(project)) == ExitCode.INTEGRITY_FAILED
    assert not (project / "attach").exists()


def test_records_that_cannot_be_read_exit_5_before_the_server_is_asked(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked = _serves(monkeypatch, StatementMissing("timed_out"))
    project.mkdir()
    assert _code(_run(project)) == ExitCode.INVALID_INPUT
    assert asked == []


def test_a_folder_for_the_files_that_exists_exits_2_before_the_server_is_asked(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_records(project)
    (project / "attach").mkdir()
    asked = _serves(monkeypatch, StatementMissing("timed_out"))
    assert _code(_run(project)) == ExitCode.USAGE_ERROR
    assert asked == []


def test_an_unlinked_project_exits_2_before_anything_is_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(git_project(tmp_path / "unlinked"))
    asked = _serves(monkeypatch, StatementMissing("timed_out"))
    result = _run(tmp_path / "nowhere")
    assert _code(result) == ExitCode.USAGE_ERROR
    assert "has no platform section" in str(result.exception)
    assert asked == []


def test_the_statement_is_asked_of_the_linked_server_for_the_records_run(
    project: Path, trusted: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked = _serves(monkeypatch, StatementFound(write_records(project)))
    assert _run(project).exit_code == ExitCode.OK
    assert asked == [("https://api.example.test/v1", RUN_ID)]


def test_a_server_address_that_is_not_the_linked_servers_is_a_usage_error(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_records(project)
    monkeypatch.setenv("ILTERO_API_URL", "https://other.example.test/v1")
    assert _code(_run(project)) == ExitCode.USAGE_ERROR


@pytest.mark.parametrize(
    "failure",
    [
        NotStoredError("While asking for the run's statement, the server did not answer in time"),
        RetryLaterError("While asking for the run's statement, the server asked the CLI to wait", 30.0),
    ],
    ids=["not reached", "asked to retry later"],
)
def test_a_server_that_gives_no_answer_exits_7_with_the_reason_not_reached(
    failure: NotStoredError, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_records(project)
    _serves(monkeypatch, failure)
    result = _run(project, "--format", "json")
    assert result.exit_code == ExitCode.RECORD_NOT_SAVED
    assert json.loads(result.stdout) == {
        "written": False,
        "reason": "not_reached",
        "exit_code": 7,
        "signing_keys_file": GIVEN_FILE,
    }
    assert failure.message in result.output


def test_a_record_that_is_not_canonical_exits_5_without_asking_the_server(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_record_bytes(project, json.dumps(json.loads(files_of(ADMITTED)[0]), indent=2).encode())
    asked = _serves(monkeypatch, StatementMissing("timed_out"))
    assert _code(_run(project)) == ExitCode.INVALID_INPUT
    assert asked == []


def test_the_record_of_a_deployment_exits_5_without_asking_the_server(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_record_bytes(project, files_of("record_of_a_deploy_of_an_image")[0])
    asked = _serves(monkeypatch, StatementMissing("timed_out"))
    result = _run(project)
    assert _code(result) == ExitCode.INVALID_INPUT
    assert "not the record of an image build" in str(result.exception)
    assert asked == []


def test_a_signing_keys_file_the_contract_refuses_exits_5_without_asking_the_server(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(signing_keys, "read_given_file", _REAL_READER)
    write_records(project)
    path = write_signing_keys(tmp_path / "keys", b"{}")
    asked = _serves(monkeypatch, StatementMissing("timed_out"))
    result = _run(project, "--signing-keys-file", str(path))
    assert _code(result) == ExitCode.INVALID_INPUT
    assert "not a signing keys file" in str(result.exception)
    assert asked == []


def test_an_expired_signing_keys_file_exits_5_without_asking_the_server(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(signing_keys, "read_given_file", _REAL_READER)
    write_records(project)
    path = write_signing_keys(tmp_path / "keys", signing_keys_bytes(expires_at="2026-11-15T00:00:00Z"))
    asked = _serves(monkeypatch, StatementMissing("timed_out"))
    result = _run(project, "--signing-keys-file", str(path))
    assert _code(result) == ExitCode.INVALID_INPUT
    assert "expired at" in str(result.exception)
    assert asked == []


def _downloads(monkeypatch: pytest.MonkeyPatch, *answers: httpx.Response | Exception) -> KeysServer:
    """Give no signing keys file, so the command downloads it from a server that gives ``answers``."""
    monkeypatch.delenv("ILTERO_SIGNING_KEYS_FILE")
    return KeysServer(monkeypatch, *answers)


def test_with_no_file_given_the_statement_is_checked_with_a_downloaded_one(
    project: Path, trusted: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _serves(monkeypatch, StatementFound(write_records(project)))
    server = _downloads(monkeypatch)
    result = _run(project, "--format", "json")
    assert result.exit_code == ExitCode.OK, result.output
    assert len(server.requests) == 1
    assert json.loads(result.stdout)["signing_keys_file"] == {
        "source": "downloaded",
        "server_address": "https://api.example.test/v1",
    }


def test_a_given_file_wins_over_a_download(project: Path, trusted: None, monkeypatch: pytest.MonkeyPatch) -> None:
    _serves(monkeypatch, StatementFound(write_records(project)))
    server = KeysServer(monkeypatch)
    result = _run(project, "--format", "json")
    assert result.exit_code == ExitCode.OK, result.output
    assert server.requests == []
    assert json.loads(result.stdout)["signing_keys_file"] == {"source": "given", "server_address": None}


def test_an_empty_signing_keys_setting_is_a_usage_error_with_no_request(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_records(project)
    server = KeysServer(monkeypatch)
    monkeypatch.setenv("ILTERO_SIGNING_KEYS_FILE", "")
    result = _run(project)
    assert _code(result) == ExitCode.USAGE_ERROR and server.requests == []


def test_a_server_with_no_signing_keys_file_exits_7_and_asks_for_no_statement(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked = _serves(monkeypatch, StatementFound(write_records(project)))
    _downloads(monkeypatch, keys_answer(b"{}", 404))
    result = _run(project)
    assert _code(result) == ExitCode.RECORD_NOT_SAVED and asked == []


def test_a_failed_download_is_reported_in_the_json_shape_of_no_statement(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _serves(monkeypatch, StatementFound(write_records(project)))
    _downloads(monkeypatch, keys_answer(b"{}", 404))
    result = _run(project, "--format", "json")
    assert _code(result) == ExitCode.RECORD_NOT_SAVED
    document = json.loads(result.stdout)
    assert document == {"written": False, "reason": "not_reached", "exit_code": 7, "signing_keys_file": None}


@pytest.mark.parametrize(
    ("answer", "reason"),
    [(403, "refused"), (401, "refused"), (404, "not_reached"), (None, "not_reached")],
    ids=["403", "401", "404", "no connection"],
)
def test_the_reason_of_a_failed_download_says_whether_the_server_refused_it(
    answer: int | None, reason: str, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _serves(monkeypatch, StatementFound(write_records(project)))
    _downloads(monkeypatch, httpx.ConnectError("refused") if answer is None else keys_answer(b"{}", answer))
    result = _run(project, "--format", "json")
    assert _code(result) == ExitCode.RECORD_NOT_SAVED
    assert json.loads(result.stdout)["reason"] == reason


def test_a_signing_keys_file_inside_out_is_refused(project: Path) -> None:
    write_records(project)
    keys = write_signing_keys(project / "keys", signing_keys_bytes())
    result = _run(project, "--signing-keys-file", str(keys))
    assert _code(result) == ExitCode.USAGE_ERROR and "apart from records" in str(result.exception)
