"""A record that is not of the stage and unit of the job is never sent, and the server's scanner refusals stop an
upload with the exit code each deserves."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import get_args

import pytest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.scanner_results_refusals import SCANNER_RESULTS_REFUSAL_ORDER

from iltero.cloud.credentials import RunToken
from iltero.cloud.models.ingest import RejectReason
from iltero.cloud.refusals import INTEGRITY_REFUSALS, NOT_STORED_REFUSALS
from iltero.cloud.submit import RECEIPTS_DIR, upload_stage
from iltero.core.exit_codes import ExitCode
from tests.unit.cloud.conftest import RUN_ID
from tests.unit.cloud.test_submit import _server, _upload
from tests.unit.commands.iac.test_iac_check_tracked import Tracked


@pytest.fixture
def out_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Path:
    """The ``--out`` of a tracked plan stage, with its own receipts removed."""
    job = Tracked(tmp_path, monkeypatch, capsys)
    code, output = job.tracked()
    assert code == ExitCode.COVERAGE_GAP, output
    shutil.rmtree(tmp_path / "out" / "units" / "root" / "plan" / RECEIPTS_DIR)
    return tmp_path / "out"


def test_a_record_of_another_stage_is_refused_before_anything_is_sent(out_dir: Path, run_token: RunToken) -> None:
    server = _server()
    code, said = _upload(server, out_dir, run_token, stage=Stage.PRE_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED and server.requests == []
    assert any("The record is of stage plan, not of this job's stage pre-deploy" in line for line in said)


def test_a_record_of_another_unit_is_refused_before_anything_is_sent(out_dir: Path, run_token: RunToken) -> None:
    shutil.copytree(out_dir / "units" / "root", out_dir / "units" / "other")
    server = _server()
    report = upload_stage(
        server.transport(),
        run_token,
        out_dir=out_dir,
        unit="other",
        stage=Stage.PLAN,
        run_id=RUN_ID,
        attempt=1,
        reply_digest=None,
    )
    assert report.exit_code == ExitCode.INTEGRITY_FAILED and server.requests == []
    assert report.error is not None and "not of this job's unit other" in report.error


@pytest.mark.parametrize(
    ("reason", "message"),
    [
        (
            "scanner_result_not_required_miscounted",
            "The record's count of checks that needed no scanner result differs",
        ),
        (
            "scanner_results_differ_from_the_server",
            "The record's scanner results differ from the ones the server works out",
        ),
        ("no_kept_files_for_scanner_results", "The record states scanner results but lists no kept files."),
        ("kept_file_holds_a_hidden_value", "A kept file holds a value that the redaction policy says must be hidden."),
        ("kept_file_differs_from_the_record", "A file sent with the record does not match it."),
        ("kept_file_missing_or_unreadable", "A kept file was not sent, was over its size limit, or could not be read."),
        ("served_exceptions_differ_from_the_server", "The exceptions the kept files hold differ from the ones the"),
        ("scanner_runs_differ_from_pin", "A stage names no scanner pin or the wrong one"),
    ],
)
def test_a_record_whose_scanner_results_or_runs_do_not_hold_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken, reason: str, message: str
) -> None:
    code, said = _upload(_server(record=lambda index: ("rejected", reason)), out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED
    assert any(message in line and reason in line for line in said)


def test_a_record_refused_because_the_scanner_pin_changed_says_to_start_the_run_again_and_stops_with_7(
    out_dir: Path, run_token: RunToken
) -> None:
    """The pipeline did nothing wrong, so the refusal is not an integrity failure."""
    reason = "scanner_pin_changed_since_run_opened"
    code, said = _upload(_server(record=lambda index: ("rejected", reason)), out_dir, run_token)
    assert code == ExitCode.RECORD_NOT_SAVED
    assert any(f"({reason})." in line and "Start the run again." in line for line in said)


def test_a_record_whose_kept_files_the_server_could_not_check_stops_with_7(out_dir: Path, run_token: RunToken) -> None:
    """The server's own check failed, so the refusal is not an integrity failure."""
    reason = "server_could_not_check_kept_files"
    code, said = _upload(_server(record=lambda index: ("rejected", reason)), out_dir, run_token)
    assert code == ExitCode.RECORD_NOT_SAVED
    assert any(
        f"({reason}). The server could not check the kept files. Run the job again later." in line for line in said
    )


def test_the_scanner_results_refusals_are_the_contracts_and_each_is_worded_once() -> None:
    assert set(SCANNER_RESULTS_REFUSAL_ORDER) <= set(get_args(RejectReason))
    worded = set(INTEGRITY_REFUSALS) | set(NOT_STORED_REFUSALS)
    assert set(SCANNER_RESULTS_REFUSAL_ORDER) <= worded


@pytest.mark.parametrize(
    ("reason", "message"),
    [
        (
            "policy_results_differ_from_the_server",
            "The server evaluated one of the record's assertions again and got a different result from the one the "
            "record states.",
        ),
        (
            "evaluation_input_does_not_hold",
            "The server could not rebuild an evaluation input from what it sent this run, or its digest differs "
            "from the one in the record.",
        ),
        (
            "assertion_not_in_the_served_bundle",
            "The record names an assertion that is not in the assertion bundle the server sent this run.",
        ),
    ],
)
def test_a_record_whose_checks_the_server_cannot_reproduce_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken, reason: str, message: str
) -> None:
    code, said = _upload(_server(record=lambda index: ("rejected", reason)), out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED
    assert any(message in " ".join(line.split()) and reason in line for line in said)


def test_a_record_made_with_another_list_of_resource_categories_says_to_install_the_matching_release_and_stops_with_7(
    out_dir: Path, run_token: RunToken
) -> None:
    """The record is sound, and only the releases differ, so the refusal is not an integrity failure."""
    reason = "resource_categories_differ_from_the_server"
    code, said = _upload(_server(record=lambda index: ("rejected", reason)), out_dir, run_token)
    assert code == ExitCode.RECORD_NOT_SAVED
    assert any(
        f"({reason}). This release of the CLI and the server have different lists of resource categories. "
        "Install the CLI release that matches the server, and start the run again." in " ".join(line.split())
        for line in said
    )


def test_a_record_whose_checks_the_server_could_not_finish_is_not_kept_and_stops_with_7(
    out_dir: Path, run_token: RunToken
) -> None:
    """Nothing is wrong with the record, so the refusal is not an integrity failure."""
    reason = "policy_evaluation_exceeded_the_server_budget"
    code, said = _upload(_server(record=lambda index: ("rejected", reason)), out_dir, run_token)
    assert code == ExitCode.RECORD_NOT_SAVED
    assert any(
        "could not finish evaluating the record's assertions again." in " ".join(line.split())
        and "Run the job again once. If the answer is the same," in " ".join(line.split())
        for line in said
    )


def test_every_refusal_that_says_what_to_do_is_a_reason_the_server_gives() -> None:
    assert set(NOT_STORED_REFUSALS) <= set(get_args(RejectReason))


def test_no_refusal_is_both_an_integrity_failure_and_one_that_blames_nothing_sent() -> None:
    # The integrity map is read first, so a reason in both would silently become exit 9.
    assert not set(INTEGRITY_REFUSALS) & set(NOT_STORED_REFUSALS)
