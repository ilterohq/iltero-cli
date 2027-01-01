"""``iltero run close``: close the run of the job's pipeline run for the project's stack and an environment."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import get_args

import pytest
from typer.testing import CliRunner, Result

from iltero.cli import app
from iltero.cloud.models.run_close import MissingDocument
from iltero.cloud.transport import Transport
from iltero.commands.platform import close
from iltero.commands.platform import close as close_command
from iltero.core.exceptions import IlteroError, RecordNotSavedError
from tests.conftest import git_project
from tests.unit.cloud.conftest import (
    JOB_ID,
    RUN_ID,
    STACK_ID,
    Recorder,
    json_response,
    runner_issues,
)
from tests.unit.cloud.test_close import close_answer
from tests.unit.cloud.test_close_stage_gaps import SAMPLE_ANSWER, gap, refused, with_gaps, with_no_unit

runner = CliRunner()
_CLOSE = ["run", "close", "--environment", "production"]


def _code(result: Result) -> int:
    """The exit code the CLI's entry point gives: an error's own code, or the runner's."""
    return int(result.exception.code) if isinstance(result.exception, IlteroError) else result.exit_code


def test_run_open_no_longer_exists(job: Path) -> None:
    """The first stage's ``iac check`` opens the run, so there is no command of its own for it."""
    result = runner.invoke(app, ["run", "open", "--stage", "plan", "--environment", "production"])
    assert _code(result) == 2 and "No such command 'open'" in result.output


@pytest.mark.parametrize("found", [True, False], ids=["no platform section", "no configuration"])
def test_a_project_not_linked_to_a_server_cannot_close_a_run(
    found: bool, job: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recorder = _closing(monkeypatch, close_answer())
    if found:
        monkeypatch.chdir(git_project(tmp_path / "unlinked"))
        why = "has no platform section"
    else:
        (tmp_path / "elsewhere").mkdir()
        monkeypatch.chdir(tmp_path / "elsewhere")
        why = "No .iltero/config.yml was found"
    result = runner.invoke(app, _CLOSE)
    assert _code(result) == 2 and recorder.requests == []
    assert "Closing a run requires a server" in str(result.exception) and why in str(result.exception)


def test_close_needs_the_environment_or_the_application(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = _closing(monkeypatch, close_answer())
    result = runner.invoke(app, ["run", "close"])
    assert _code(result) == 2 and "--application to close a build run" in str(result.exception)
    assert recorder.requests == []


def test_close_of_an_image_deploy_run_names_its_application_and_environment(
    job: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    answer = close_answer(stack_id=None, environment_key="production", application_key="api")
    recorder = _closing(monkeypatch, answer)
    result = runner.invoke(app, ["run", "close", "--environment", "production", "--application", "api"])
    assert _code(result) == 0, result.output
    assert json.loads(recorder.requests[0].content) == {"application_key": "api", "environment_key": "production"}


def test_close_of_a_build_run_names_its_application(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = _closing(monkeypatch, close_answer(stack_id=None, environment_key=None, application_key="api"))
    result = runner.invoke(app, ["run", "close", "--application", "api"])
    assert _code(result) == 0, result.output
    assert json.loads(recorder.requests[0].content) == {"application_key": "api"}


def test_close_takes_no_run_id(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = _closing(monkeypatch, close_answer())
    result = runner.invoke(app, [*_CLOSE, "--run-id", RUN_ID])
    assert _code(result) == 2 and "No such option" in result.output
    assert recorder.requests == []


def test_close_names_the_project_s_stack_and_the_environment(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = _closing(monkeypatch, close_answer(environment_key="staging"))
    result = runner.invoke(app, ["run", "close", "--environment", "staging"])
    assert _code(result) == 0, result.output
    request = recorder.requests[0]
    assert (request.method, request.url.path) == ("POST", "/v1/runs/close")
    assert json.loads(request.content) == {"stack_id": STACK_ID, "environment_key": "staging"}


def test_close_lists_an_assertion_missing_at_two_stages_once_for_each(
    job: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (owed,) = close_answer()["not_evaluated"]
    at_plan = {**owed, "stage": "plan", "event_id": RUN_ID[:-1] + "1"}
    at_pre_deploy = {**owed, "stage": "pre_deploy", "event_id": RUN_ID[:-1] + "2"}
    _closing(monkeypatch, close_answer(not_evaluated=[at_plan, at_pre_deploy], not_evaluated_count=2))
    result = runner.invoke(app, _CLOSE)
    assert _code(result) == 0, result.output
    output = " ".join(result.output.split())
    assert (
        "2 required assertions never got an accepted result. An assertion required at two stages counts once for each."
        in (output)
    )
    assert "Unit root: 2 assertions not evaluated, 1 document not accepted, 0 stages with no record." in output
    assert output.index(f"{owed['assertion']['id']} 1.0.0, plan stage") < output.index(
        f"{owed['assertion']['id']} 1.0.0, pre-deploy stage"
    )


def test_close_lists_what_the_run_owed_and_never_got(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = Recorder(json_response(200, close_answer()))

    def transport(api_url: str, environ: object, *, sleep: object) -> Transport:
        return recorder.transport()

    monkeypatch.setattr(close_command, "Transport", transport)
    result = runner.invoke(app, _CLOSE)
    assert _code(result) == 0, result.output
    assert (
        "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED" in result.output and "never reached its stage" in result.output
    )
    assert "Unit root: 1 assertion not evaluated, 1 document not accepted, 0 stages with no record." in result.output
    assert "1 required assertion never got an accepted result." in result.output
    assert "1 required document was never accepted." in result.output
    assert "Required assertions that never got an accepted result:" in result.output
    assert "Required documents that were never accepted:" in result.output
    # User-visible text says "required", never "owe".
    assert not re.search(r"\bow(e|es|ed|ing)\b", result.output, re.IGNORECASE)
    assert (
        "The server kept no copy of the resource identities document of the pre-deploy stage that it could tie to "
        "the unit." in result.output
    )
    assert recorder.requests[0].url.path == "/v1/runs/close"


def test_close_counts_each_unit_and_says_how_many_assertions_it_did_not_list(
    job: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    listed = [close_answer()["not_evaluated"][0] | {"unit": "network", "stage": "post_verify"}]
    documents = [{"unit": "root", "stage": "post_deploy", "document": "resource_identities", "reason": "not_received"}]
    units = [
        {"unit": "network", "not_evaluated_count": 1, "missing_documents_count": 0, "stage_gaps_count": 0},
        {"unit": "root", "not_evaluated_count": 0, "missing_documents_count": 1, "stage_gaps_count": 0},
    ]
    answer = close_answer(not_evaluated=listed, missing_documents=documents, units=units)
    _closing(monkeypatch, answer)
    result = runner.invoke(app, _CLOSE)
    assert _code(result) == 0, result.output
    output = result.output
    assert output.index("Unit network: 1 assertion") < output.index(
        "Unit root: 0 assertions not evaluated, 1 document not accepted, 0 stages with no record."
    )
    assert "kept no copy of the resource identities document of the post-deploy stage" in output
    # An assertion's stage is written the way a sentence says it, as the documents' stage is.
    assert "post-verify stage:" in output and "post_verify" not in output
    assert "more are not listed here" not in output


def test_close_says_a_build_s_image_index_was_sent_and_refused(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    documents = [{"unit": "root", "stage": "plan", "document": "image_index", "reason": "refused"}]
    units = [{"unit": "root", "not_evaluated_count": 0, "missing_documents_count": 1, "stage_gaps_count": 0}]
    _closing(
        monkeypatch, close_answer(not_evaluated=[], not_evaluated_count=0, missing_documents=documents, units=units)
    )
    result = runner.invoke(app, _CLOSE)
    assert _code(result) == 0, result.output
    assert "The image index of the plan stage was sent, and the server refused every copy." in result.output


def test_close_says_how_many_assertions_the_answer_did_not_list(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    owed = [
        close_answer()["not_evaluated"][0]
        | {
            "assertion": {**close_answer()["not_evaluated"][0]["assertion"], "id": f"ILT.A.N{i:04}"},
            "event_id": RUN_ID[:-4] + f"{i:04}",
        }
        for i in range(1000)
    ]
    units = [{"unit": "root", "not_evaluated_count": 1003, "missing_documents_count": 1, "stage_gaps_count": 0}]
    _closing(monkeypatch, close_answer(not_evaluated=owed, not_evaluated_count=1003, units=units))
    result = runner.invoke(app, _CLOSE)
    assert _code(result) == 0, result.output
    assert (
        "1003 required assertions never got an accepted result" in result.output
        and "3 more are not listed here" in result.output
    )


def test_close_of_a_run_that_named_no_unit_says_the_run_owed_it(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    owed = close_answer()["not_evaluated"][0] | {"unit": None}
    document = {"unit": None, "stage": "plan", "document": "resource_identities", "reason": "not_received"}
    _closing(monkeypatch, close_answer(not_evaluated=[owed], missing_documents=[document]))
    result = runner.invoke(app, _CLOSE)
    assert _code(result) == 0, result.output
    assert "The whole run (it named no unit)" in result.output


def test_close_against_another_server_than_the_linked_one_asks_for_no_token(
    job: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[object] = []
    monkeypatch.setattr(close_command, "with_job_identity", lambda *args, **kwargs: asked.append(args))
    monkeypatch.setenv("ILTERO_API_URL", "https://another.example.test/v1")
    result = runner.invoke(app, _CLOSE)
    assert _code(result) == 2 and "the project's configuration is linked to" in str(result.exception)
    assert asked == []


def test_close_without_the_server_s_address_sends_nothing(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ILTERO_API_URL")
    assert _code(runner.invoke(app, _CLOSE)) == 2


def _closing(monkeypatch: pytest.MonkeyPatch, answer: dict[str, object]) -> Recorder:
    recorder = Recorder(json_response(200, answer))

    def transport(api_url: str, environ: object, *, sleep: object) -> Transport:
        return recorder.transport()

    monkeypatch.setattr(close_command, "Transport", transport)
    return recorder


def test_close_keeps_the_server_s_answer_under_out(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _closing(monkeypatch, close_answer())
    out = job.parent / "closed"
    result = runner.invoke(app, [*_CLOSE, "--out", str(out)])
    assert _code(result) == 0, result.output
    assert json.loads((out / close_command.CLOSE_FILE).read_bytes())["run_id"] == RUN_ID


def test_close_with_format_json_prints_the_answer_as_close_json_keeps_it(
    job: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _closing(monkeypatch, close_answer())
    out = job.parent / "closed"
    result = runner.invoke(app, [*_CLOSE, "--out", str(out), "--format", "json"])
    assert _code(result) == 0, result.output
    assert json.loads(result.stdout) == json.loads((out / close_command.CLOSE_FILE).read_bytes())


def test_close_with_an_out_it_cannot_write_to_asks_the_server_nothing(
    job: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recorder = _closing(monkeypatch, close_answer())
    out = job.parent / "a-file"
    out.write_bytes(b"not a folder")
    assert _code(runner.invoke(app, [*_CLOSE, "--out", str(out)])) == 7
    assert recorder.requests == []


def test_close_writes_the_answer_file_even_when_stdout_closed(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _closing(monkeypatch, close_answer())

    def closed(answer: object) -> None:
        raise RecordNotSavedError("the output stream was closed before the result was written")

    monkeypatch.setattr(close_command, "_print_answer", closed)
    out = job.parent / "closed"
    assert _code(runner.invoke(app, [*_CLOSE, "--out", str(out)])) == 7
    assert json.loads((out / close_command.CLOSE_FILE).read_bytes())["run_id"] == RUN_ID


def test_close_prints_the_answer_before_it_writes_the_file(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _closing(monkeypatch, close_answer())

    def refuse(path: Path, data: bytes, *, durable: bool) -> None:
        raise RecordNotSavedError("cannot write close.json")

    monkeypatch.setattr(close_command, "atomic_write_private", refuse)
    result = runner.invoke(app, [*_CLOSE, "--out", str(job.parent / "closed")])
    assert _code(result) == 7
    assert f"Run {RUN_ID} closed" in result.output


def test_close_of_a_run_that_owed_nothing_more_says_so(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    nothing = close_answer(not_evaluated_count=0, not_evaluated=[], missing_documents_count=0, missing_documents=[])
    _closing(monkeypatch, nothing)
    result = runner.invoke(app, _CLOSE)
    assert (
        _code(result) == 0
        and "0 required assertions never got" in result.output
        and "0 required documents were never accepted" in result.output
    )


def test_close_sends_the_job_s_own_identity_token(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = _closing(monkeypatch, close_answer())
    asked = runner_issues(monkeypatch, {"check_run_id": int(JOB_ID)})
    result = runner.invoke(app, _CLOSE)
    assert _code(result) == 0, result.output
    assert asked == ["https://api.example.test/runs"]
    assert recorder.requests[0].headers["Authorization"].startswith("Bearer eyJ")


def test_close_without_an_identity_token_sends_nothing(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_URL")
    recorder = _closing(monkeypatch, close_answer())
    result = runner.invoke(app, _CLOSE)
    assert _code(result) == 2 and recorder.requests == []


def test_close_is_sent_again_with_a_new_identity_token_when_asked_to_wait(
    job: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("iltero.cloud.status_answers.random.uniform", lambda low, high: 0.0)
    recorder = Recorder(json_response(503, {}, {"Retry-After": "0"}), json_response(200, close_answer()))

    def transport_for(api_url: str, environ: object, *, sleep: object) -> Transport:
        return recorder.transport()

    monkeypatch.setattr(close_command, "Transport", transport_for)
    asked = runner_issues(monkeypatch, {"check_run_id": int(JOB_ID)})
    result = runner.invoke(app, _CLOSE)
    assert _code(result) == 0, result.output
    assert len(recorder.requests) == 2 and len(asked) == 2


def test_close_words_every_missing_document_and_every_reason_the_server_may_give() -> None:
    fields = MissingDocument.model_fields
    assert set(close.MISSING) == set(get_args(fields["reason"].annotation))
    assert set(close.DOCUMENTS) == set(get_args(fields["document"].annotation))


# The server's sample answer, for the stack and the environment the test project is linked to.
_SAMPLE_OF_THE_PROJECT = {**SAMPLE_ANSWER, "stack_id": STACK_ID, "environment_key": "production"}


def _closed_text(monkeypatch: pytest.MonkeyPatch, answer: dict[str, object]) -> str:
    recorder = Recorder(json_response(200, answer))

    def transport(api_url: str, environ: object, *, sleep: object) -> Transport:
        return recorder.transport()

    monkeypatch.setattr(close_command, "Transport", transport)
    result = runner.invoke(app, _CLOSE)
    assert result.exit_code == 0, result.output
    return " ".join(result.output.split())


def test_close_says_what_each_stage_that_accepted_no_record_refused_or_could_not_check(
    job: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = _closed_text(monkeypatch, _SAMPLE_OF_THE_PROJECT)
    assert "The server accepted no record for 2 stages of the run's units." in output
    assert "Unit root: 2 assertions not evaluated, 0 documents not accepted, 2 stages with no record." in output
    assert "Stages the server accepted no record for: Unit root: pre-deploy stage:" in output
    assert "Refused record sha256:9c1d2e3f" in output and ": run_mismatch." in output
    assert "Refused upload sha256:1a2b3c4d" in output and ": not_json." in output
    assert "Record sha256:2b3c4d5e" in output and "was not checked: the run ended before its check." in output
    assert "post-deploy stage: No record of it arrived, or the unit never reached it." in output
    assert "upload limit" not in output


def test_close_says_when_a_check_did_not_finish(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    unfinished = {"digest": "sha256:" + "3" * 64, "reason": "check_did_not_finish"}
    output = _closed_text(monkeypatch, with_gaps(gap("root", "plan", records_not_checked=[unfinished])))
    assert f"Record {unfinished['digest']} was not checked: its check did not finish." in output


def test_close_names_no_stage_gap_when_every_stage_accepted_a_record(
    job: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = _closed_text(monkeypatch, with_gaps())
    assert "The server accepted no record for 0 stages of the run's units." in output
    assert "Stages the server accepted no record for:" not in output


def test_close_names_the_whole_run_when_a_run_that_holds_no_unit_has_a_stage_gap(
    job: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = _closed_text(monkeypatch, with_no_unit(gap(None, "plan", refused_uploads=[refused("sha256:" + "4" * 64)])))
    assert (
        "Stages the server accepted no record for: The whole run (it named no unit): plan stage: Refused upload"
        in output
    )


def test_close_says_the_listed_refusals_may_not_be_all_of_them_when_the_upload_budget_ran_out(
    job: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    exceeded = {"stage": "pre_deploy", "unit": "root", "received_at": "2026-09-16T19:00:00Z"}
    output = _closed_text(monkeypatch, {**_SAMPLE_OF_THE_PROJECT, "upload_budget_exceeded": exceeded})
    assert (
        "An upload of the pre-deploy stage for unit root exceeded the run's upload limit. The server received it at "
        "2026-09-16T19:00:00Z. The refusals listed may not be all of them." in output
    )


def test_close_leaves_out_the_unit_of_the_upload_that_passed_the_budget_when_it_named_none(
    job: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    exceeded = {"stage": "plan", "unit": None, "received_at": "2026-09-16T19:00:00Z"}
    output = _closed_text(monkeypatch, {**_SAMPLE_OF_THE_PROJECT, "upload_budget_exceeded": exceeded})
    assert "An upload of the plan stage exceeded" in output
