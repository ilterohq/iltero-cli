"""``iltero iac runtime check``: what it records, sends, prints and exits with."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from iltero.assurance.iac.runtime.check import tracked
from iltero.assurance.iac.runtime.check.run_result import NOTHING_WAS_CHECKED
from iltero.cli import _run
from iltero.core import console
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.iac.runtime.check.conftest import as_the_tracked_samples  # noqa: F401 - a fixture
from tests.unit.assurance.iac.runtime.check.tracked_samples import ACCOUNT, LEFT_OUT_ARN, MAIN, sample
from tests.unit.cloud.conftest import RUN_DIGEST_KEY_VALUE, json_response
from tests.unit.cloud.iac.runtime_server import token_value
from tests.unit.commands.iac.runtime_job import Ran, RuntimeJob

pytestmark = pytest.mark.usefixtures("as_the_tracked_samples")


@pytest.fixture
def job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> RuntimeJob:
    return RuntimeJob(tmp_path, monkeypatch, capsys, units=True)


def _only_the_database(job: RuntimeJob, *, passes: bool) -> None:
    job.documented = ["database"]
    if passes:
        job.findings[0]["status_code"] = "PASS"


def _units(ran: Ran) -> dict[str, dict[str, Any]]:
    return {unit["unit"]: unit for unit in ran.document()["units"]}


def _records_sent(job: RuntimeJob) -> int:
    return job.server.asked.count("record")


def test_every_record_accepted_and_every_check_passed_exits_0(job: RuntimeJob) -> None:
    _only_the_database(job, passes=True)
    ran = job.check()
    assert ran.code == ExitCode.OK, ran.out + ran.err
    assert "The runtime check passed. Every check that applies passed" in ran.out
    assert "Check: Every required check that applies to this unit passed." in ran.out
    assert "Record: The server accepted the record." in ran.out
    assert "The run requires 1 assertion. It selected at least one resource" in ran.out
    assert ran.out.count('"Accepted" means that the server took the record.') == 1
    assert "Unit database: the server accepted the record." in ran.out
    assert "Waiting for the server's answers. The CLI stops when 30 minutes pass without a new one." in ran.out
    assert "Close the run from a later job: iltero run close --runtime-check --environment" in ran.out
    assert "This check joined run" in ran.out
    assert _records_sent(job) == 1


def test_every_record_accepted_with_a_failed_check_exits_1(job: RuntimeJob) -> None:
    _only_the_database(job, passes=False)
    ran = job.check("--format", "json")
    assert ran.code == ExitCode.ASSERTION_FAILED, ran.out + ran.err
    unit = _units(ran)["database"]
    assert (unit["check"]["outcome"], unit["upload"]["status"]) == ("checks_not_met", "accepted")
    assert ran.document()["reasons"] == ["At least one check failed in these units: database."]
    assert ran.document()["exit_code"] == ran.code


def test_a_failed_check_stays_visible_when_a_coverage_gap_ranks_higher(job: RuntimeJob) -> None:
    ran = job.check()
    assert ran.code == ExitCode.COVERAGE_GAP, ran.out + ran.err
    assert "At least one check failed in these units:" in ran.out
    assert "Unit database: the server accepted the record." in ran.out
    assert "Unit left-out: the server accepted the record." in ran.out


def test_one_refused_record_exits_7_and_the_failed_check_still_shows(job: RuntimeJob) -> None:
    _only_the_database(job, passes=False)

    def refused(request: httpx.Request) -> httpx.Response:
        submission = request.url.path.rsplit("/", 1)[1]
        body = job.server.records[submission]
        return json_response(
            200, job.server.final(submission, body, status="refused", outcome="rejected", reason="run_mismatch")
        )

    job.server.on_poll = refused
    ran = job.check("--format", "json")
    assert ran.code == ExitCode.RECORD_NOT_SAVED, ran.out + ran.err
    unit = _units(ran)["database"]
    assert (unit["check"]["outcome"], unit["upload"]["status"]) == ("checks_not_met", "refused")
    assert "At least one check failed in these units: database." in ran.document()["reasons"]
    assert any(reason.startswith("The record upload had a problem") for reason in ran.document()["reasons"])


def test_an_empty_reading_exits_6_and_says_why(job: RuntimeJob) -> None:
    ran = job.run(job.arguments("--scanner-wrote-no-report", "--upload", "--format", "json"))
    assert ran.code == ExitCode.COVERAGE_GAP, ran.out + ran.err
    document = ran.document()
    assert (document["scanner_wrote_no_report"], document["read_at"]) == (True, None)
    assert any("scanner wrote no report" in reason for reason in document["reasons"])


def test_a_unit_with_nothing_to_check_beside_a_checked_one_says_so_and_exits_0(job: RuntimeJob) -> None:
    """The database unit has only a security group, which no check selects. The other unit has a database."""
    none_selected = sample(f"{MAIN}_empty_reading_no_selected_type")
    job.other_documents["database"] = none_selected.file("applied-identities-database.json")
    job.findings = job.findings[1:2]
    job.findings[0]["resources"][0]["uid"] = LEFT_OUT_ARN
    ran = job.check("--format", "json")
    assert ran.code == ExitCode.OK, ran.out + ran.err
    database = _units(ran)["database"]["check"]
    assert (database["outcome"], database["sentence"]) == ("nothing_to_check", NOTHING_WAS_CHECKED)


def test_no_answer_in_time_exits_7_with_the_advice(job: RuntimeJob) -> None:
    _only_the_database(job, passes=True)

    def still_pending(request: httpx.Request) -> httpx.Response:
        submission = request.url.path.rsplit("/", 1)[1]
        return json_response(202, job.server.pending_of(submission, job.server.records[submission]))

    job.server.on_poll = still_pending
    ran = job.check()
    assert ran.code == ExitCode.RECORD_NOT_SAVED, ran.out + ran.err
    assert "Record: The CLI has no answer it can rely on for the record" in ran.out
    assert "Do not close the run yet" in ran.out


def test_a_write_failure_halfway_exits_non_zero_and_names_the_missing_units(
    job: RuntimeJob, monkeypatch: pytest.MonkeyPatch
) -> None:
    keep = tracked.keep_runtime_record

    def fails_for_one(layout: Any, *args: Any, **kwargs: Any) -> Any:
        if layout.unit == "left-out":
            raise OSError(28, "No space left on device")
        return keep(layout, *args, **kwargs)

    monkeypatch.setattr(tracked, "keep_runtime_record", fails_for_one)
    ran = job.check("--format", "json")
    assert ran.code not in (ExitCode.OK, ExitCode.ASSERTION_FAILED, ExitCode.INDETERMINATE)
    document = ran.document()
    assert document["units_without_record"] == ["left-out"]
    assert "No record was written for these units: left-out." in document["reasons"]
    assert _units(ran)["left-out"]["record"] is None
    assert _units(ran)["left-out"]["upload"]["status"] == "not_sent"


@pytest.mark.parametrize(
    ("raised", "code"), [(KeyboardInterrupt(), 130), (RuntimeError("boom"), ExitCode.EVALUATOR_ERROR)]
)
def test_an_interrupt_or_a_defect_names_the_units_without_a_record(
    job: RuntimeJob, raised: BaseException, code: int
) -> None:
    def stop(request: httpx.Request) -> httpx.Response:
        raise raised

    job.server.on_record = stop
    ran = job.check()
    assert ran.code == code, ran.out + ran.err
    assert "ended early. Records it sent may still be accepted. Do not close the run" in ran.err
    assert "No record was written for these units:\nError: left-out" in ran.err


@pytest.mark.parametrize("output_format", ["text", "json"])
def test_an_interrupt_while_waiting_says_not_to_close(job: RuntimeJob, output_format: str) -> None:
    def stop(request: httpx.Request) -> httpx.Response:
        raise KeyboardInterrupt

    job.server.on_poll = stop
    ran = job.check("--format", output_format)
    assert ran.code == 130, ran.out + ran.err
    assert "Records it sent may still be accepted. Do not close the run" in ran.err
    assert "joined run" in (ran.err if output_format == "json" else ran.out)
    if output_format == "json":
        assert ran.out == ""


def test_a_refusal_before_anything_is_sent_says_so(job: RuntimeJob) -> None:
    job.account = "4444" + "5555" + "6666"
    report = job.report().rename(job.tmp_path / f"{ACCOUNT}.ocsf.json")
    ran = job.run(job.arguments("--scanner-report", str(report), "--upload"))
    assert ran.code == ExitCode.INVALID_INPUT, ran.out + ran.err
    assert "ended early. No file and no record was sent to the server." in ran.err
    assert ACCOUNT not in ran.out + ran.err
    assert job.server.asked.count("record") == 0


class _Broken:
    """A standard output that cannot be written."""

    encoding = "utf-8"

    def __init__(self, error: OSError) -> None:
        self.error = error

    def write(self, text: str) -> int:
        raise self.error

    def flush(self) -> None:
        raise self.error

    def isatty(self) -> bool:
        return False

    def fileno(self) -> int:
        raise OSError("no file descriptor")


@pytest.mark.parametrize("output_format", ["text", "json"])
@pytest.mark.parametrize(
    "error", [BrokenPipeError(32, "Broken pipe"), OSError(28, "No space left")], ids=["broken pipe", "full disk"]
)
def test_an_output_that_cannot_be_written_never_stops_the_upload_and_exits_7(
    job: RuntimeJob, monkeypatch: pytest.MonkeyPatch, output_format: str, error: OSError
) -> None:
    _only_the_database(job, passes=True)
    monkeypatch.setattr(console.console, "quiet", False)
    argv = job.arguments("--scanner-report", str(job.report()), "--upload", "--format", output_format)
    monkeypatch.setattr(sys, "argv", ["iltero", *argv])
    with monkeypatch.context() as patched:
        patched.setattr(sys, "stdout", _Broken(error))
        code = _run()
    del console.console._buffer[:]
    assert code == ExitCode.RECORD_NOT_SAVED, job.capsys.readouterr().err
    assert (_records_sent(job), job.server.asked.count("poll")) == (1, 1)


@pytest.mark.parametrize("output_format", ["text", "json"])
def test_no_resource_name_account_token_or_key_is_printed(job: RuntimeJob, output_format: str) -> None:
    ran = job.check("--format", output_format)
    said = ran.out + ran.err
    private = [ACCOUNT, "runtime-check-vector", "arn:aws", RUN_DIGEST_KEY_VALUE, token_value(1), token_value(2)]
    for unit in ("database", "left-out"):
        served = json.loads(sample(MAIN).file(f"applied-identities-{unit}.json"))
        private += [each["iac"]["address"] for each in served["resolved"]]
    assert [each for each in private if each in said] == []


def test_the_token_and_the_digest_key_are_in_no_file_written(job: RuntimeJob) -> None:
    job.check()
    secrets = [RUN_DIGEST_KEY_VALUE.encode(), token_value(1).encode(), token_value(2).encode()]
    found = [
        path.name
        for path in job.tmp_path.rglob("*")
        if path.is_file() and any(secret in path.read_bytes() for secret in secrets)
    ]
    assert found == []


def test_the_first_token_is_for_the_first_unit_of_the_units_file(job: RuntimeJob) -> None:
    job.check()
    assert job.server.tokens[token_value(1)] == "database"


def test_a_project_without_a_units_file_opens_the_run_for_the_unit_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    job = RuntimeJob(tmp_path, monkeypatch, capsys, units=False)
    ran = job.check("--format", "json")
    assert job.server.tokens[token_value(1)] == "root"
    assert set(_units(ran)) == {"database", "left-out", "root"}
    assert ran.document()["units_without_applied_identities"] == ["root"]
    assert any("covers no deployment of unit root" in reason for reason in ran.document()["reasons"])
    assert ran.code == ExitCode.COVERAGE_GAP


def test_a_unit_the_server_covers_that_the_units_file_leaves_out_stops_the_check(job: RuntimeJob) -> None:
    job.declare_units("database")
    job.serve()
    ran = job.check()
    assert ran.code == ExitCode.INVALID_INPUT, ran.out + ran.err
    assert "No record was written. The server's run" in ran.err
    assert "Those units are: left-out." in ran.err
    assert "Or deploy the stack with the current units file, then check again." in ran.err
    assert not (job.out / "run.json").exists()


def test_the_help_text_says_what_the_command_needs(job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("COLUMNS", "200")
    ran = job.run(["iac", "runtime", "check", "--help"])
    assert ran.code == ExitCode.OK
    said = " ".join(ran.out.replace("\u2502", " ").split())
    for option in ("--scanner-report", "--scanner-wrote-no-report", "--opening-unit", "--upload", "--environment"):
        assert option in said
    assert "It does not mean that the checks passed." in said
    assert "iltero run close --runtime-check --environment <name>" in said
    for absent in ("--store", "--advisory", "--unit ", "--custom-policy"):
        assert absent not in said
