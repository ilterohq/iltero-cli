"""Uploading a stage of a tracked run: what is sent, in which order, and what each answer the server gives means."""

from __future__ import annotations

import dataclasses
import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import get_args

import httpx
import pytest
from iltero_schemas.canonical.common.encoding import canonical_bytes
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.profiles import reads_server_held_parts
from pydantic import BaseModel

from iltero.cloud import submit
from iltero.cloud.credentials import RunToken
from iltero.cloud.event_batches import batches as _batches
from iltero.cloud.models.ingest import MAX_BATCH_EVENTS, MAX_UPLOAD_BYTES, RejectReason
from iltero.cloud.refusals import INTEGRITY_REFUSALS
from iltero.cloud.submit import RECEIPTS_DIR, upload_stage
from iltero.core.exit_codes import ExitCode
from tests.unit.cloud.conftest import RUN_ID, Server, json_response, outcome_for
from tests.unit.commands.iac.test_iac_check_tracked import Tracked

EVENTS = ("POST", "/v1/assurance/events")
RECORD = ("POST", "/v1/assurance/records")
Decide = Callable[[int], tuple[str, str | None]]


def _accepted(index: int) -> tuple[str, str | None]:
    return ("accepted", None)


@pytest.fixture
def out_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Path:
    """The ``--out`` of a tracked plan stage, written with no evaluator. The stage sent its record when it ran, so its
    own receipts are removed: each test here sees only the receipts of the upload it makes."""
    job = Tracked(tmp_path, monkeypatch, capsys)
    code, output = job.tracked()
    assert code == ExitCode.COVERAGE_GAP, output
    shutil.rmtree(tmp_path / "out" / "units" / "root" / "plan" / RECEIPTS_DIR)
    return tmp_path / "out"


def _server(events: Decide = _accepted, record: Decide = _accepted) -> Server:
    return Server(
        {
            EVENTS: lambda request: outcome_for(request, events),
            RECORD: lambda request: outcome_for(request, record),
        }
    )


def _upload(
    server: Server,
    out_dir: Path,
    token: RunToken,
    attempt: int | None = 1,
    stage: Stage = Stage.PLAN,
    run_id: str = RUN_ID,
) -> tuple[ExitCode, list[str]]:
    # A stage that reads the server's reply names the reply it read; any digest stands in for it here.
    reply_digest = "sha256:" + "f" * 64 if reads_server_held_parts(IAC_CHANGE.name, stage) else None
    report = upload_stage(
        server.transport(),
        token,
        out_dir=out_dir,
        unit="root",
        stage=stage,
        run_id=run_id,
        attempt=attempt,
        reply_digest=reply_digest,
    )
    return report.exit_code, [*report.lines, *report.warnings, *([report.error] if report.error else [])]


def test_the_record_then_the_results_are_sent(out_dir: Path, run_token: RunToken) -> None:
    server = _server()
    code, said = _upload(server, out_dir, run_token)
    assert code == ExitCode.OK, said
    assert [(r.method, r.url.path) for r in server.requests] == [RECORD, EVENTS]
    batch = json.loads(server.requests[1].content)
    assert (batch["run_id"], batch["stage"], batch["unit"]) == (RUN_ID, "plan", "root")
    assert batch["events"] and all(event["evaluation"]["stage"] == "plan" for event in batch["events"])


def test_what_is_sent_is_exactly_what_the_record_holds(out_dir: Path, run_token: RunToken) -> None:
    server = _server()
    _upload(server, out_dir, run_token)
    car = out_dir / "units" / "root" / "car.json"
    assert server.requests[0].content == car.read_bytes()
    recorded = [e for e in json.loads(car.read_bytes())["events"] if e["evaluation"]["stage"] == "plan"]
    assert json.loads(server.requests[1].content)["events"] == recorded


def test_each_answer_is_kept_as_a_receipt(out_dir: Path, run_token: RunToken) -> None:
    code, _ = _upload(_server(), out_dir, run_token)
    receipts = sorted((out_dir / "units" / "root" / "plan" / RECEIPTS_DIR).glob("*.json"))
    assert code == ExitCode.OK and len(receipts) == 2
    assert {json.loads(path.read_bytes())["route"] for path in receipts} == {"upload_events", "upload_record"}


def test_a_refused_result_stops_the_upload_with_7(out_dir: Path, run_token: RunToken) -> None:
    server = _server(events=lambda index: ("rejected", "bundle_not_in_run_settings"))
    code, said = _upload(server, out_dir, run_token)
    assert code == ExitCode.RECORD_NOT_SAVED and any("bundle_not_in_run_settings" in line for line in said)
    assert [r.url.path for r in server.requests] == [RECORD[1], EVENTS[1]]


class _RefusingBatch:
    """A batch model that refuses every document, as the contract would refuse a malformed one."""

    class _Shape(BaseModel):
        run_id: int

    @classmethod
    def model_validate(cls, document: object) -> BaseModel:
        return cls._Shape.model_validate({"run_id": "secret-value"})


def test_a_batch_that_does_not_fit_the_contract_stops_the_upload_with_9_and_quotes_no_value(
    out_dir: Path, run_token: RunToken, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(submit, "AssuranceEventBatch", _RefusingBatch)
    server = _server()
    code, said = _upload(server, out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED
    assert any("does not match the record format" in line for line in said)
    assert not any("secret-value" in line for line in said)
    assert [r.url.path for r in server.requests] == [RECORD[1]]


@pytest.mark.parametrize("refused", ["events", "record"])
def test_a_result_naming_another_plan_than_the_run_holds_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken, refused: str
) -> None:
    decide = {refused: lambda index: ("rejected", "plan_differs_from_pinned_plan")}
    code, said = _upload(_server(**decide), out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED
    assert any("The plan in the record is not the one set for this unit in this run." in line for line in said)


@pytest.mark.parametrize("refused", ["events", "record"])
@pytest.mark.parametrize(
    ("reason", "message"),
    [
        ("applied_plan_not_named", "The unit's resource identities document does not name the plan that was applied."),
        (
            "address_not_in_reported_plan_addresses",
            "The unit's resource identities document names a resource that is not in the list of addresses the "
            "pre-deploy job reported for its plan.",
        ),
    ],
)
def test_a_result_refused_for_its_resource_identities_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken, refused: str, reason: str, message: str
) -> None:
    decide = {refused: lambda index: ("rejected", reason)}
    code, said = _upload(_server(**decide), out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED
    assert any(message in line for line in said)


def test_a_record_of_another_run_is_never_sent(out_dir: Path, run_token: RunToken) -> None:
    server = _server()
    code, said = _upload(server, out_dir, run_token, run_id="11111111-1111-4111-8111-aaaaaaaaaaaa")
    assert code == ExitCode.INTEGRITY_FAILED and server.requests == []
    assert any("not of this job's run" in line for line in said)


def test_a_local_record_is_never_sent(recorded: Path, run_token: RunToken) -> None:
    server = _server()
    code, said = _upload(server, recorded, run_token)
    assert code == ExitCode.INTEGRITY_FAILED and server.requests == []
    assert any("The record is of a local run, not of a run the server opened" in line for line in said)


def test_a_result_naming_another_image_than_the_run_holds_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken
) -> None:
    code, said = _upload(
        _server(record=lambda index: ("rejected", "image_differs_from_pinned_image")), out_dir, run_token
    )
    assert code == ExitCode.INTEGRITY_FAILED
    assert any("The image in the record is not the one set for this unit in this run." in line for line in said)


def test_a_result_naming_another_change_than_the_plan_stage_record_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken
) -> None:
    code, said = _upload(_server(record=lambda index: ("rejected", "plan_differs_from_plan_stage")), out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED
    assert any("The record's change or plan stage is not the one the server accepted" in line for line in said)
    assert any(
        "Give this stage the --out folder that the plan stage of the most recent attempt wrote"
        in " ".join(line.split())
        for line in said
    )


def test_a_later_record_of_a_unit_with_no_accepted_plan_stage_record_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken
) -> None:
    code, said = _upload(_server(record=lambda index: ("rejected", "plan_stage_record_missing")), out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED
    assert any("The server has accepted no plan-stage record for this unit." in line for line in said)


def test_a_plan_stage_record_not_written_for_the_sending_token_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken
) -> None:
    code, said = _upload(
        _server(record=lambda index: ("rejected", "plan_stage_not_from_this_token")), out_dir, run_token
    )
    assert code == ExitCode.INTEGRITY_FAILED
    assert any(
        "The record's reference time is not the time at which the server issued the run token that sent the record."
        in line
        for line in said
    )


def test_a_record_without_an_accepted_pre_deploy_record_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken
) -> None:
    # The server refuses only the record for this reason, so the record of the apply reaches it.
    code, said = _upload(_server(record=lambda index: ("rejected", "pre_deploy_record_missing")), out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED
    assert any(
        "The server has accepted no pre-deploy record for this unit. The run expects one before the stages that "
        "follow it." in " ".join(line.split())
        for line in said
    )


def test_a_record_whose_stages_differ_from_the_run_s_is_not_stored(out_dir: Path, run_token: RunToken) -> None:
    code, said = _upload(
        _server(record=lambda index: ("rejected", "expected_stages_differ_from_run")), out_dir, run_token
    )
    assert code == ExitCode.RECORD_NOT_SAVED
    assert any("expected_stages_differ_from_run" in line for line in said)


def test_a_record_whose_stage_states_other_required_checks_is_not_stored(out_dir: Path, run_token: RunToken) -> None:
    """The server refuses a record whose stage states another set of required checks than the run pinned."""
    code, said = _upload(
        _server(record=lambda index: ("rejected", "required_checks_differ_from_run")), out_dir, run_token
    )
    assert code == ExitCode.RECORD_NOT_SAVED
    assert any("required_checks_differ_from_run" in line for line in said)


@pytest.mark.parametrize(
    "reason",
    [
        "repository_differs_from_run",
        "environment_differs_from_run",
        "project_directory_differs_from_stack",
        "project_directory_differs_from_run",
        "commit_differs_from_run",
        "project_tree_differs_from_run",
    ],
)
def test_a_record_of_another_repository_environment_folder_or_commit_than_the_run_s_is_not_stored(
    out_dir: Path, run_token: RunToken, reason: str
) -> None:
    """The server holds a run to one repository, one commit and one project folder, which must be its stack's folder
    when it deploys a stack."""
    code, said = _upload(_server(record=lambda index: ("rejected", reason)), out_dir, run_token)
    assert code == ExitCode.RECORD_NOT_SAVED
    assert any(reason in line for line in said)


def test_a_record_whose_enforcement_mode_differs_from_the_run_s_is_not_stored(
    out_dir: Path, run_token: RunToken
) -> None:
    code, said = _upload(
        _server(record=lambda index: ("rejected", "enforcement_mode_differs_from_run")), out_dir, run_token
    )
    assert code == ExitCode.RECORD_NOT_SAVED
    assert any("enforcement_mode_differs_from_run" in line for line in said)


def test_a_record_listing_other_approvals_than_the_server_served_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken
) -> None:
    code, said = _upload(_server(record=lambda index: ("rejected", "approvals_differ_from_served")), out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED
    assert any("The approvals in the record differ from the ones the server sent" in line for line in said)


@pytest.mark.parametrize("route", ["record", "events"])
def test_what_was_sent_with_reply_the_server_did_not_send_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken, route: str
) -> None:
    server = _server(**{route: lambda index: ("rejected", "reply_not_from_server")})
    code, said = _upload(server, out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED
    assert any(
        "(reply_not_from_server). The record holds a reply that does not match the one the server sent" in line
        for line in said
    )


def test_a_record_naming_another_build_than_the_server_accepted_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken
) -> None:
    code, said = _upload(
        _server(record=lambda index: ("rejected", "build_differs_from_accepted_build")), out_dir, run_token
    )
    assert code == ExitCode.INTEGRITY_FAILED
    assert any("The record names a different build from the one the server accepted" in line for line in said)


def test_a_record_stating_other_scan_settings_than_the_run_s_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken
) -> None:
    code, said = _upload(
        _server(record=lambda index: ("rejected", "scan_settings_differ_from_run")), out_dir, run_token
    )
    assert code == ExitCode.INTEGRITY_FAILED
    assert any("The record's scan settings differ from the run's" in line for line in said)


def test_a_record_naming_another_copy_of_the_exceptions_than_the_server_served_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken
) -> None:
    code, said = _upload(
        _server(record=lambda index: ("rejected", "served_exceptions_not_served_to_run")), out_dir, run_token
    )
    assert code == ExitCode.INTEGRITY_FAILED
    assert any("names a different copy of the exceptions from the one the server sent" in line for line in said)


def test_a_record_excepting_failures_the_served_exceptions_do_not_cover_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken
) -> None:
    code, said = _upload(
        _server(record=lambda index: ("rejected", "served_exceptions_differ_from_served")), out_dir, run_token
    )
    assert code == ExitCode.INTEGRITY_FAILED
    assert any(
        "The record says exceptions cover failed checks that the server's exceptions do not cover."
        in " ".join(line.split())
        for line in said
    )


def test_a_record_listing_other_assertions_outside_the_activity_than_the_run_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken
) -> None:
    code, said = _upload(
        _server(record=lambda index: ("rejected", "assertions_outside_the_activity_differ")), out_dir, run_token
    )
    assert code == ExitCode.INTEGRITY_FAILED
    assert any(
        "lists different assertions as outside its activity from the run's settings" in " ".join(line.split())
        for line in said
    )


def test_a_record_carrying_another_pre_deploy_stage_than_its_attempt_kept_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken
) -> None:
    code, said = _upload(
        _server(record=lambda index: ("rejected", "pre_deploy_differs_from_pre_deploy_stage")), out_dir, run_token
    )
    assert code == ExitCode.INTEGRITY_FAILED
    assert any(
        "The record's pre-deploy stage is not the one the server kept." in " ".join(line.split()) for line in said
    )


def test_a_record_carrying_another_post_deploy_stage_than_its_attempt_kept_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken
) -> None:
    code, said = _upload(
        _server(record=lambda index: ("rejected", "post_deploy_differs_from_post_deploy_stage")), out_dir, run_token
    )
    assert code == ExitCode.INTEGRITY_FAILED
    assert any(
        "The record's post-deploy stage is not the one the server kept." in " ".join(line.split()) for line in said
    )


def test_a_result_whose_status_differs_from_the_served_reply_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken
) -> None:
    code, said = _upload(
        _server(events=lambda index: ("rejected", "status_differs_from_served_reply")), out_dir, run_token
    )
    assert code == ExitCode.INTEGRITY_FAILED
    assert any("states a different status from the server's reply for this unit." in line for line in said)


def test_a_record_refused_because_the_state_after_the_apply_was_not_read_is_not_stored(
    out_dir: Path, run_token: RunToken
) -> None:
    code, said = _upload(_server(record=lambda index: ("rejected", "state_not_read_after_apply")), out_dir, run_token)
    assert code == ExitCode.RECORD_NOT_SAVED
    assert any("state_not_read_after_apply" in line for line in said)


def test_a_malformed_result_is_a_defect_of_the_cli(out_dir: Path, run_token: RunToken) -> None:
    code, _ = _upload(_server(events=lambda index: ("invalid", "schema_invalid")), out_dir, run_token)
    assert code == ExitCode.EVALUATOR_ERROR


def test_a_different_result_kept_in_a_first_attempt_is_named(out_dir: Path, run_token: RunToken) -> None:
    code, said = _upload(_server(events=lambda index: ("conflict", None)), out_dir, run_token)
    assert code == ExitCode.OK and any("already keeps a different result for the assertion" in line for line in said)


def test_a_different_record_kept_in_a_first_attempt_ends_with_7(out_dir: Path, run_token: RunToken) -> None:
    code, said = _upload(_server(record=lambda index: ("conflict", None)), out_dir, run_token)
    assert code == ExitCode.RECORD_NOT_SAVED and any(
        "This run also sent the server a different version of the record." in line for line in said
    )


def test_results_sent_again_by_a_re_run_are_counted_once(out_dir: Path, run_token: RunToken) -> None:
    conflict: Decide = lambda index: ("conflict", None)  # noqa: E731
    code, said = _upload(_server(events=conflict, record=conflict), out_dir, run_token, attempt=2)
    assert code == ExitCode.OK
    assert [line for line in said if "attempt 2" in line] and not [line for line in said if "already keeps" in line]


def test_a_ci_system_with_no_attempts_is_never_taken_for_a_re_run(out_dir: Path, run_token: RunToken) -> None:
    """Such a system gives a re-run job a new run, so a result kept already is a different one, and is named."""
    code, said = _upload(_server(events=lambda index: ("conflict", None)), out_dir, run_token, attempt=None)
    assert code == ExitCode.OK and any("already keeps a different result for the assertion" in line for line in said)


def test_the_summary_counts_each_answer(out_dir: Path, run_token: RunToken) -> None:
    server = _server(events=lambda index: ("duplicate", None) if index else ("accepted", None))
    code, said = _upload(server, out_dir, run_token)
    assert code == ExitCode.OK and any("1 accepted" in line and "duplicate" in line for line in said)


def test_an_answer_for_another_body_is_a_defect(out_dir: Path, run_token: RunToken) -> None:
    def wrong(request: httpx.Request) -> httpx.Response:
        answer = json.loads(outcome_for(request, _accepted).read())
        return json_response(200, {**answer, "body_digest": "sha256:" + "0" * 64})

    code, said = _upload(Server({EVENTS: wrong, RECORD: wrong}), out_dir, run_token)
    assert code == ExitCode.EVALUATOR_ERROR and any("another body" in line for line in said)


def test_an_answer_with_too_few_results_is_a_defect(out_dir: Path, run_token: RunToken) -> None:
    def short(request: httpx.Request) -> httpx.Response:
        answer = json.loads(outcome_for(request, _accepted).read())
        return json_response(200, {**answer, "results": answer["results"][:1]})

    code, said = _upload(Server({EVENTS: short, RECORD: short}), out_dir, run_token)
    assert code == ExitCode.EVALUATOR_ERROR and any("results for" in line for line in said)


def test_a_record_that_does_not_read_back_as_its_bytes_is_not_sent(out_dir: Path, run_token: RunToken) -> None:
    car = out_dir / "units" / "root" / "car.json"
    car.write_text(json.dumps(json.loads(car.read_bytes()), indent=2), encoding="utf-8")
    server = _server()
    code, _ = _upload(server, out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED and server.requests == []


def test_batches_hold_at_most_2000_results() -> None:
    events = [{"n": index} for index in range(MAX_BATCH_EVENTS + 1)]
    assert [len(batch) for batch in _batches(events)] == [MAX_BATCH_EVENTS, 1]


def test_batches_stay_under_the_body_limit() -> None:
    big = {"pad": "x" * (MAX_UPLOAD_BYTES // 3)}
    assert [len(batch) for batch in _batches([big, big, big, big])] == [2, 2]


def test_a_real_batch_stays_under_the_body_limit(out_dir: Path) -> None:
    events = json.loads((out_dir / "units" / "root" / "car.json").read_bytes())["events"]
    for batch in _batches(events * 400):
        assert len(canonical_bytes({"events": batch})) < MAX_UPLOAD_BYTES


def test_a_stage_that_sends_files_with_its_record_sends_nothing_and_stops_with_7(
    out_dir: Path, run_token: RunToken, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The kept plan and scanner files go with the record, so this CLI sends none of the stage, never part of it."""
    activity = dataclasses.replace(
        IAC_CHANGE, named_documents=lambda car: {Stage.PLAN: {"redacted_plan": ("artifacts/plan.json",)}}
    )
    monkeypatch.setattr(submit, "ACTIVITIES", {IAC_CHANGE.name: activity})
    server = _server()
    code, said = _upload(server, out_dir, run_token)
    assert code == ExitCode.RECORD_NOT_SAVED and server.requests == []
    assert "sends its redacted plan together with its record" in said[-1] and "Nothing was sent" in said[-1]


def test_every_refusal_that_stops_an_upload_with_9_is_a_reason_the_server_gives() -> None:
    # A misspelt reason would never match, so that refusal would stop the upload with 7 instead.
    assert set(INTEGRITY_REFUSALS) <= set(get_args(RejectReason))
