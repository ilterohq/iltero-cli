"""``iltero iac runtime check``: the opening unit, what the run leaves out, and how each kind of problem ends."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

from iltero.assurance.iac.adapters.scanners import prowler
from iltero.assurance.iac.runtime.check import tracked
from iltero.cloud.identity.job_identity import ID_TOKEN_VARIABLE
from iltero.commands.iac import runtime as runtime_command
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.iac.runtime.check.conftest import as_the_tracked_samples  # noqa: F401 - a fixture
from tests.unit.assurance.iac.runtime.check.tracked_samples import ACCOUNT, MAIN, OBSERVED_AT, sample
from tests.unit.cloud.conftest import JOB_ID, identity_token_with, json_response
from tests.unit.cloud.iac.runtime_server import token_value, upload_id
from tests.unit.commands.iac.runtime_job import RuntimeJob

pytestmark = pytest.mark.usefixtures("as_the_tracked_samples")


@pytest.fixture
def job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> RuntimeJob:
    return RuntimeJob(tmp_path, monkeypatch, capsys, units=True)


def _without_a_units_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> RuntimeJob:
    return RuntimeJob(tmp_path, monkeypatch, capsys, units=False)


def _database_passing(job: RuntimeJob) -> None:
    job.documented = ["database"]
    job.findings[0]["status_code"] = "PASS"


def _given_identity_token(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"):
        monkeypatch.delenv(name)
    monkeypatch.setenv(ID_TOKEN_VARIABLE, identity_token_with({"check_run_id": int(JOB_ID)}))


@pytest.mark.parametrize("token", ["fetched", "given"])
def test_an_opening_unit_opens_a_run_of_one_unit_without_a_units_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], token: str
) -> None:
    job = _without_a_units_file(tmp_path, monkeypatch, capsys)
    _database_passing(job)
    if token == "given":
        _given_identity_token(monkeypatch)
    ran = job.check("--opening-unit", "database", "--format", "json")
    assert ran.code == ExitCode.OK, ran.out + ran.err
    assert [unit["unit"] for unit in ran.document()["units"]] == ["database"]
    assert job.server.tokens[token_value(1)] == "database"


def test_an_opening_unit_name_is_checked_like_any_unit_name(job: RuntimeJob) -> None:
    ran = job.check("--opening-unit", "a/b")
    assert ran.code == ExitCode.USAGE_ERROR, ran.out + ran.err
    assert job.server.requests == []


def test_every_unit_is_covered_when_an_opening_unit_is_given(job: RuntimeJob) -> None:
    ran = job.check("--opening-unit", "left-out", "--format", "json")
    assert job.server.tokens[token_value(1)] == "left-out"
    assert [unit["unit"] for unit in ran.document()["units"]] == ["database", "left-out"]


def test_an_opening_unit_the_units_file_leaves_out_exits_2_and_sends_nothing(job: RuntimeJob) -> None:
    ran = job.check("--opening-unit", "payments")
    assert ran.code == ExitCode.USAGE_ERROR, ran.out + ran.err
    assert "Pass --opening-unit with one of: database, left-out." in ran.err
    assert job.server.requests == []


def test_an_opening_unit_the_server_knows_no_deployment_of_is_said(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    job = _without_a_units_file(tmp_path, monkeypatch, capsys)
    ran = job.check("--opening-unit", "payments")
    assert ran.code == ExitCode.COVERAGE_GAP, ran.out + ran.err
    assert "The run covers no deployment of unit payments, which opened it." in ran.out
    assert "Check again with --opening-unit and a unit that was deployed." in ran.out
    assert "Deploy unit payments" not in ran.out


def test_units_the_run_does_not_cover_are_named(job: RuntimeJob) -> None:
    job.declare_units("database", "left-out", "payments")
    job.without = []
    job.no_longer_current = ["retired"]
    job.serve()
    ran = job.check("--format", "json")
    document = ran.document()
    assert document["units_declared_not_covered"] == ["payments"], ran.out + ran.err
    assert document["units_no_longer_current"] == ["retired"]
    text = job.run(job.arguments("--scanner-report", str(job.report()), "--upload", "--out", str(job.tmp_path / "b")))
    assert "The project declares these units, but the run does not cover them" in text.out
    assert "units that are no longer in the units file. They were not checked:\n  retired" in text.out


def test_units_known_only_from_documents_may_be_missing(job: RuntimeJob) -> None:
    ran = job.check()
    assert "The server has no list of the stack's current units." in ran.out


def test_a_units_file_unit_without_a_document_exits_6(job: RuntimeJob) -> None:
    _database_passing(job)
    job.without = ["left-out"]
    job.serve()
    ran = job.check("--format", "json")
    assert ran.code == ExitCode.COVERAGE_GAP, ran.out + ran.err
    document = ran.document()
    assert document["units_without_applied_identities"] == ["left-out"]
    assert document["units_may_be_missing"] is False
    said = "The server sent this run no applied identities document for these units: left-out."
    assert said in document["reasons"]
    assert sum("no applied identities document" in reason for reason in document["reasons"]) == 1


def test_an_undecided_check_exits_3(job: RuntimeJob) -> None:
    _database_passing(job)
    job.findings[0]["status_code"] = "MANUAL"
    ran = job.check()
    assert ran.code == ExitCode.INDETERMINATE, ran.out + ran.err
    assert "At least one check could not be decided in these units:\n    database" in ran.out


def test_an_unexpected_account_exits_5(job: RuntimeJob) -> None:
    job.account = "4444" + "5555" + "6666"
    ran = job.check()
    assert ran.code == ExitCode.INVALID_INPUT, ran.out + ran.err
    assert ACCOUNT not in ran.out + ran.err


def test_the_identities_documents_are_read_from_the_server(job: RuntimeJob) -> None:
    job.serve(identities_through_the_server=True)
    ran = job.check()
    assert job.server.asked.count("identities") == 2, ran.out + ran.err
    assert job.server.asked.count("record") == 2


def test_a_document_that_does_not_have_its_digest_exits_9(job: RuntimeJob) -> None:
    served = sample(MAIN).file("applied-identities-database.json")
    job.serve(identities_through_the_server=True)
    job.document_of = lambda unit: served + b" "  # type: ignore[method-assign]
    ran = job.check()
    assert ran.code == ExitCode.INTEGRITY_FAILED, ran.out + ran.err
    assert "is open on the server. No file and no record was sent to it." in ran.err


@pytest.mark.parametrize("status", [401, 429])
def test_a_refused_or_limited_token_request_ends_the_check(job: RuntimeJob, status: int) -> None:
    job.server.on_token = lambda request: json_response(status, {"detail": "no"})
    ran = job.check()
    assert ran.code == ExitCode.RECORD_NOT_SAVED, ran.out + ran.err
    assert job.server.asked.count("record") == 0
    assert not (job.out / "run.json").exists()


def test_one_given_identity_token_cannot_serve_two_units(job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> None:
    _given_identity_token(monkeypatch)
    ran = job.check()
    assert ran.code == ExitCode.USAGE_ERROR, ran.out + ran.err
    assert "is open on the server. No file and no record was sent to it." in ran.err
    assert job.server.asked.count("record") == 0


def test_an_out_folder_that_cannot_be_made_sends_nothing(job: RuntimeJob) -> None:
    (job.tmp_path / "file").write_text("", encoding="utf-8")
    job.out = job.tmp_path / "file" / "out"
    ran = job.check()
    assert ran.code == ExitCode.RECORD_NOT_SAVED, ran.out + ran.err
    assert job.server.requests == []


@pytest.mark.skipif(sys.platform == "win32", reason="making a link needs a privilege there")
def test_a_units_folder_that_is_a_link_sends_nothing(job: RuntimeJob) -> None:
    job.out.mkdir()
    (job.tmp_path / "elsewhere").mkdir()
    (job.out / "units").symlink_to(job.tmp_path / "elsewhere", target_is_directory=True)
    ran = job.check()
    assert ran.code == ExitCode.RECORD_NOT_SAVED, ran.out + ran.err
    assert job.server.requests == []
    assert list((job.tmp_path / "elsewhere").iterdir()) == []


def _bad_report(kind: str, job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = job.tmp_path / f"{ACCOUNT}.ocsf.json"
    if kind == "link":
        path.symlink_to(job.report())
    elif kind == "not JSON":
        path.write_bytes(b"not json")
    elif kind == "not a finding":
        path.write_bytes(b"[{}]")
    elif kind == "too large":
        monkeypatch.setattr(prowler, "MAX_GIVEN_BYTES", 10)
        return job.report().rename(path)
    elif kind == "name":
        return job.report().rename(job.tmp_path / f"{ACCOUNT}\u2215one.json")
    return path


@pytest.mark.parametrize("kind", ["missing", "link", "not JSON", "not a finding", "too large", "name"])
def test_a_refusal_of_the_report_never_prints_its_path(
    job: RuntimeJob, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    if kind == "link" and sys.platform == "win32":
        pytest.skip("making a link needs a privilege there")
    path = _bad_report(kind, job, monkeypatch)
    ran = job.run(job.arguments("--scanner-report", str(path), "--upload"))
    assert ran.code in (ExitCode.USAGE_ERROR, ExitCode.INVALID_INPUT), ran.out + ran.err
    assert "The file given with --scanner-report" in ran.err
    assert ACCOUNT not in ran.out + ran.err
    assert job.server.requests == []


def test_the_json_names_what_the_text_says(job: RuntimeJob) -> None:
    ran = job.check("--format", "json")
    document: dict[str, Any] = ran.document()
    database = document["units"][0]
    assert database["summary"].endswith("summary.json") and database["record"].endswith("car.json")
    assert (document["assertions_required"], document["assertions_with_a_resource"]) == (1, 1)
    assert set(document["unmatched_resources"]) == {"count", "failed", "by_reason"}
    assert document["read_at"].startswith("2026-")
    assert document["report_names_no_account"] is False
    assert document["next"][-1].startswith("Close the run from a later job")


def test_a_token_request_that_is_refused_keeps_the_report_path_private(job: RuntimeJob) -> None:
    job.server.on_token = lambda request: httpx.Response(401)
    report = job.report().rename(job.tmp_path / f"{ACCOUNT}.ocsf.json")
    ran = job.run(job.arguments("--scanner-report", str(report), "--upload"))
    assert ran.code != ExitCode.OK and ACCOUNT not in ran.out + ran.err


def test_a_document_older_than_the_latest_deployment_leaves_the_check_incomplete(job: RuntimeJob) -> None:
    _database_passing(job)
    job.later_apply = "00000000-0000-4000-8000-00000000000a"
    job.serve()
    ran = job.check("--format", "json")
    assert ran.code == ExitCode.COVERAGE_GAP, ran.out + ran.err
    database = ran.document()["units"][0]["check"]
    assert database["sentence"].startswith("The check of this unit is incomplete.")
    assert "The check of these units is incomplete: database." in ran.document()["reasons"]


@pytest.mark.parametrize(
    ("seconds", "said"), [(-(7 * 3600), "was made more than 6 hours"), (3600, "in the future")], ids=["old", "future"]
)
def test_a_report_outside_the_time_of_this_machine_sends_nothing(job: RuntimeJob, seconds: int, said: str) -> None:
    observed = datetime.fromisoformat(OBSERVED_AT).timestamp()
    for finding in job.findings:
        finding["time"] = int(observed) + seconds
    ran = job.check()
    assert ran.code == ExitCode.INVALID_INPUT, ran.out + ran.err
    assert said in ran.err
    assert job.server.requests == []


def _halfway(job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> None:
    keep = tracked.keep_runtime_record

    def fails_for_one(layout: Any, *args: Any, **kwargs: Any) -> Any:
        if layout.unit == "left-out":
            raise OSError(28, "No space left on device")
        return keep(layout, *args, **kwargs)

    monkeypatch.setattr(tracked, "keep_runtime_record", fails_for_one)


def _second_token_refused(job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> None:
    answer = job.server.on_token

    def refused(request: httpx.Request) -> httpx.Response:
        if json.loads(request.content)["unit"] == "left-out":
            return json_response(401, {"detail": "no"})
        return answer(request)

    job.server.on_token = refused


def _not_checked(job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        submission = request.url.path.rsplit("/", 1)[1]
        body = job.server.records[submission]
        return json_response(
            200, job.server.final(submission, body, status="not_checked", not_checked="check_did_not_finish")
        )

    job.server.on_poll = answer


def _not_found(job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> None:
    job.server.on_poll = lambda request: json_response(404, {"detail": "no"})


@pytest.mark.parametrize("output_format", ["text", "json"])
@pytest.mark.parametrize("problem", [_halfway, _second_token_refused, _not_checked, _not_found])
def test_closing_is_not_advised_unless_every_record_was_checked(
    job: RuntimeJob, monkeypatch: pytest.MonkeyPatch, problem: Callable[..., None], output_format: str
) -> None:
    problem(job, monkeypatch)
    ran = job.check("--format", output_format)
    said = "\n".join(ran.document()["next"]) if output_format == "json" else ran.out.split("Next:")[1]
    assert "If the run is still open, do not close it yet." in said, ran.out + ran.err
    assert "Close the run from a later job" not in said


def test_an_unreadable_answer_exits_7_beside_a_unit_that_exits_6(job: RuntimeJob) -> None:
    def unreadable_for_the_first(request: httpx.Request) -> httpx.Response:
        if request.url.path.rsplit("/", 1)[1] == upload_id(1):
            return json_response(200, {"nothing": "of the kind"})
        return job.server.accepted(request)

    job.server.on_poll = unreadable_for_the_first
    ran = job.check("--format", "json")
    units = ran.document()["units"]
    assert units[1]["check"]["exit_code"] == ExitCode.COVERAGE_GAP
    assert units[0]["upload"]["status"] == "no_answer"
    assert units[0]["upload"]["exit_code"] == ExitCode.RECORD_NOT_SAVED
    assert ran.code == ExitCode.RECORD_NOT_SAVED, ran.out + ran.err


def test_the_json_names_no_summary_that_was_not_written(job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> None:
    upload = runtime_command.upload_runtime_check

    def and_the_summaries_are_gone(*args: Any, **kwargs: Any) -> Any:
        sent = upload(*args, **kwargs)
        for summary in job.out.rglob("summary.json"):
            summary.unlink()
        return sent

    monkeypatch.setattr(runtime_command, "upload_runtime_check", and_the_summaries_are_gone)
    ran = job.check("--format", "json")
    assert [unit["summary"] for unit in ran.document()["units"]] == [None, None], ran.out + ran.err
