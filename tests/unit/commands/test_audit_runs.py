"""``iltero audit runs`` over the contract's run list vectors: its exit codes and what it prints."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.reference_time import ReferenceTime
from iltero_schemas.run_list import read_run_list_statement
from iltero_schemas.statement import RUN_STATEMENT_DOES_NOT_HOLD
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.vector_signing_keys import SERVER_KEY_ID

from iltero.assurance.car.report.display import (
    first_run_list,
    run_list_checks,
    run_list_does_not_show,
    run_list_signed_by,
)
from iltero.assurance.car.run_list.coverage import record_coverage
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.unit.assurance.car.run_list.vectors import (
    CHAIN_CASES,
    RUN_LISTS_VECTORS,
    case_file,
    cases_of,
    record_folder,
    run_audit,
    run_runs,
    trust_for,
    write_envelope,
)

VALID = cases_of("run_lists_valid")
REFUSED = cases_of("run_lists_invalid", "signed_cases.json")
REISSUES = cases_of("run_list_reissues")
# The refusals of a file that is not a run list at all, which exit 5; every other refusal exits 9.
NOT_A_RUN_LIST_REASONS = {"payload_not_a_run_list", "payload_not_canonical"}


def _problem_reasons(document: dict[str, Any]) -> list[str]:
    return sorted(problem["reason"] for problem in document["problems"])


@pytest.mark.parametrize("case", VALID, ids=lambda case: case["name"])
def test_a_valid_run_list_exits_0_and_names_its_month_and_digest(
    case: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_for(monkeypatch, case["trust_set"])
    code, out, err = run_runs(monkeypatch, capsys, str(case_file(case["file"])))
    assert (code, err) == (ExitCode.OK, "")
    assert f"Month: {case['period_start'][:7]}, from {case['period_start']}" in out
    assert f"Content digest: {case['content_digest']}" in out


def test_a_valid_run_list_prints_who_signed_it_and_the_contract_s_closing_words(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = VALID[0]
    trust_for(monkeypatch, case["trust_set"])
    _, out, _ = run_runs(monkeypatch, capsys, str(case_file(case["file"])))
    words = " ".join(out.split())
    file = signing_keys_source().required_file()
    assert run_list_signed_by(SERVER_KEY_ID, file) in words
    assert first_run_list() in words
    closing = " ".join([run_list_checks(), *run_list_does_not_show()])
    assert words.endswith(" ".join(closing.split()))


def test_the_times_of_a_run_list_are_printed_in_utc(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = VALID[2]
    trust_for(monkeypatch, case["trust_set"])
    _, out, _ = run_runs(monkeypatch, capsys, str(case_file(case["file"])))
    lines = out.splitlines()
    assert "  Statements read at: 2026-11-03T00:00:00Z" in lines
    assert "  Issued at: 2026-11-03T01:00:00Z" in lines


def test_a_month_with_too_many_runs_says_so_in_the_contract_s_words(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = next(each for each in VALID if each["listing"] == "too_many_runs_to_list")
    trust_for(monkeypatch, case["trust_set"])
    code, out, _ = run_runs(monkeypatch, capsys, str(case_file(case["file"])))
    assert code == ExitCode.OK
    assert f"The run list for this month names no runs: the server counted {case['run_count']}" in out


def test_a_re_issued_run_list_says_what_the_server_states_it_replaces(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = next(each for each in VALID if each["name"] == "reissued_run_list")
    trust_for(monkeypatch, case["trust_set"])
    code, out, _ = run_runs(monkeypatch, capsys, str(case_file(case["file"])))
    assert code == ExitCode.OK
    assert "The server states that this run list replaces the run list it names by its digest" in out


@pytest.mark.parametrize("case", REFUSED, ids=lambda case: case["name"])
def test_a_refused_run_list_exits_5_when_it_is_not_a_run_list_and_9_otherwise(
    case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_for(monkeypatch, case["trust_set"])
    path = write_envelope(tmp_path, "run-list.json", case["envelope"])
    code, out, _ = run_runs(monkeypatch, capsys, str(path), "--format", "json")
    (shown,) = json.loads(out)["run_lists"]
    expected = ExitCode.INVALID_INPUT if case["refused"] in NOT_A_RUN_LIST_REASONS else ExitCode.INTEGRITY_FAILED
    assert (code, shown["refusal"]["reason"], shown["failed"]) == (expected, case["refused"], True)


def test_a_run_list_signed_with_a_revoked_key_says_a_re_issue_may_exist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = next(each for each in REFUSED if each["refused"] == "key_revoked")
    trust_for(monkeypatch, case["trust_set"])
    path = write_envelope(tmp_path, "run-list.json", case["envelope"])
    code, out, _ = run_runs(monkeypatch, capsys, str(path))
    assert code == ExitCode.INTEGRITY_FAILED
    assert "a re-issued run list may exist for this month" in out
    assert "Content digest: sha256:" in out


# What the command finds when a re-issued run list is given with the run list it replaces, by case. A re-issue that
# does not verify is refused, and one that does is compared with the run list it names by its digest, if that is given.
# A run list signed with a revoked key stands aside only for the re-issue that names it by its digest.
REISSUE_RESULTS = {
    "reissue_for_a_revoked_key": (ExitCode.OK, None),
    "reissue_naming_another_replaced_digest": (ExitCode.INTEGRITY_FAILED, "key_revoked"),
    "reissue_naming_another_replaced_key": (ExitCode.INTEGRITY_FAILED, "reissued_by_the_replaced_key"),
    "reissue_with_another_ledger_head": (ExitCode.INTEGRITY_FAILED, "reissued_run_list_differs"),
    "reissue_with_another_run": (ExitCode.INTEGRITY_FAILED, "reissued_run_list_differs"),
    "reissue_issued_at_the_same_time": (ExitCode.INTEGRITY_FAILED, "key_not_valid_at_the_issue"),
    "reissue_issued_earlier": (ExitCode.INTEGRITY_FAILED, "key_not_valid_at_the_issue"),
}


def test_every_re_issue_case_has_an_expected_result() -> None:
    assert set(REISSUE_RESULTS) == {case["name"] for case in REISSUES}


@pytest.mark.parametrize("case", REISSUES, ids=lambda case: case["name"])
def test_a_re_issued_run_list_given_with_the_one_it_replaces_is_compared_with_it(
    case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_for(monkeypatch, "run_list_key_revoked")
    replaced = write_envelope(tmp_path, "replaced.json", case["replaced"])
    reissued = write_envelope(tmp_path, "reissued.json", case["reissued"])
    code, out, _ = run_runs(monkeypatch, capsys, str(replaced), str(reissued), "--format", "json")
    document = json.loads(out)
    expected_code, expected_reason = REISSUE_RESULTS[case["name"]]
    reasons = [
        *_problem_reasons(document),
        *(each["refusal"]["reason"] for each in document["run_lists"] if each["failed"]),
    ]
    assert code == expected_code
    assert (expected_reason is None and not reasons) or expected_reason in reasons


def _statements_of_one_trust_set(case: dict[str, Any]) -> list[dict[str, Any]]:
    """The run statements of a case that one trust file verifies: those the first one is checked under. The case that
    re-issues a statement twice names a trust set for each, and one trust file cannot be all of them, so this test
    checks only the statements of the first one's trust set there, not the others."""
    statements: list[dict[str, Any]] = case["run_statements"]
    return [each for each in statements if each["trust_set"] == statements[0]["trust_set"]]


@pytest.mark.parametrize("case", CHAIN_CASES, ids=lambda case: case["name"])
def test_each_chain_case_gives_the_contract_s_problems_and_notes(
    case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    statements = _statements_of_one_trust_set(case)
    trust_for(monkeypatch, case["trust_set"], [each["trust_set"] for each in statements])
    lists = [
        write_envelope(tmp_path, f"list-{i}.json", each)
        for i, each in enumerate([*case["run_lists"], *case["compared"]])
    ]
    argv = [*map(str, lists), "--format", "json"]
    for i, each in enumerate(statements):
        argv += ["--run-statement", str(write_envelope(tmp_path, f"statement-{i}.json", each["envelope"]))]
    for record in case["records"]:
        argv += ["--record", str(record_folder(tmp_path, record))]
    code, out, _ = run_runs(monkeypatch, capsys, *argv, organization=case["organization_id"])
    document = json.loads(out)
    assert _problem_reasons(document) == sorted(case["problems"])
    assert sorted(note["reason"] for note in document["notes"]) == sorted(case["notes"])
    not_compared = any(each["not_compared"] for each in document["inputs"])
    if case["problems"]:
        assert code == ExitCode.INTEGRITY_FAILED
    else:
        assert code == (ExitCode.COVERAGE_GAP if not_compared else ExitCode.OK)


def test_a_file_that_does_not_exist_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _, _ = run_runs(monkeypatch, capsys, str(tmp_path / "missing.json"))
    assert code == ExitCode.USAGE_ERROR


def test_a_run_list_given_as_a_link_exits_5(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = VALID[0]
    trust_for(monkeypatch, case["trust_set"])
    link = tmp_path / "link.json"
    os.symlink(case_file(case["file"]), link)
    code, out, _ = run_runs(monkeypatch, capsys, str(link))
    assert code == ExitCode.INVALID_INPUT and "is a link" in out


def test_a_file_that_is_not_a_run_list_exits_5(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_keys(monkeypatch, {})
    path = tmp_path / "run-list.json"
    path.write_bytes(b"not json")
    code, out, _ = run_runs(monkeypatch, capsys, str(path))
    assert code == ExitCode.INVALID_INPUT and "is refused (not_json)" in out


def test_a_run_statement_that_is_not_one_exits_5_and_one_that_does_not_hold_exits_9(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = VALID[2]
    trust_for(monkeypatch, case["trust_set"])
    statement = tmp_path / "statement.json"
    statement.write_bytes(b"not json")
    code, out, _ = run_runs(monkeypatch, capsys, str(case_file(case["file"])), "--run-statement", str(statement))
    assert code == ExitCode.INVALID_INPUT and "statement.json is refused" in out


def test_a_file_that_is_not_a_record_exits_5(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = next(each for each in CHAIN_CASES if each["records"])
    trust_for(monkeypatch, case["trust_set"])
    unit = record_folder(tmp_path, case["records"][0])
    (unit / "car.json").write_bytes(b'{"changed": true}')
    lists = [write_envelope(tmp_path, f"list-{i}.json", each) for i, each in enumerate(case["run_lists"])]
    code, out, _ = run_runs(monkeypatch, capsys, *map(str, lists), "--record", str(unit), "--format", "json")
    refused = json.loads(out)["refused_inputs"]
    assert code == ExitCode.INVALID_INPUT
    assert [each["path"] for each in refused] == [str(unit)]


def test_a_record_whose_cited_file_is_missing_exits_9_and_is_not_compared_with_the_run_lists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = next(each for each in CHAIN_CASES if each["records"])
    trust_for(monkeypatch, case["trust_set"])
    unit = record_folder(tmp_path, case["records"][0])
    cited = unit.parent.parent / next(iter(kept_files_of(case["records"][0])))
    cited.unlink()
    lists = [write_envelope(tmp_path, f"list-{i}.json", each) for i, each in enumerate(case["run_lists"])]
    code, out, _ = run_runs(monkeypatch, capsys, *map(str, lists), "--record", str(unit), "--format", "json")
    (refused,) = json.loads(out)["refused_inputs"]
    assert code == ExitCode.INTEGRITY_FAILED
    assert refused["message"].startswith("The record does not verify.")


def test_the_organization_is_required_and_must_be_an_id(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = str(case_file(VALID[0]["file"]))
    assert run_audit(monkeypatch, capsys, "runs", path)[0] == ExitCode.USAGE_ERROR
    assert run_runs(monkeypatch, capsys, path, organization="not-an-id")[0] == ExitCode.USAGE_ERROR


def test_run_lists_of_another_organization_than_the_one_given_exit_9_and_are_reported_once(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_for(monkeypatch, "development")
    other = "d5c3a9e1-3f58-4d6a-b7c0-1e8d5a2f9c46"
    paths = [str(case_file(each["file"])) for each in VALID[:2]]
    code, out, _ = run_runs(monkeypatch, capsys, *paths, "--format", "json", organization=other)
    document = json.loads(out)
    assert code == ExitCode.INTEGRITY_FAILED
    assert [each["reason"] for each in document["problems"]] == ["run_list_of_another_organization"] * 2
    assert document["server"] is None


def test_the_server_is_taken_from_the_run_lists_and_the_output_says_so(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_for(monkeypatch, "development")
    _, out, _ = run_runs(monkeypatch, capsys, str(case_file(VALID[0]["file"])))
    assert "  Server: development (taken from the run lists, not given)" in out.splitlines()
    _, as_json, _ = run_runs(monkeypatch, capsys, str(case_file(VALID[0]["file"])), "--format", "json")
    assert (json.loads(as_json)["server"], json.loads(as_json)["server_taken_from_the_run_lists"]) == (
        "development",
        True,
    )


def test_a_run_statement_of_a_month_with_no_run_list_is_not_compared_and_exits_6(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = next(each for each in CHAIN_CASES if each["name"] == "six_run_lists_with_their_run_statements_and_records")
    trust_for(monkeypatch, case["trust_set"], [each["trust_set"] for each in case["run_statements"]])
    first = write_envelope(tmp_path, "list.json", case["run_lists"][0])
    statement = write_envelope(tmp_path, "statement.json", case["run_statements"][0]["envelope"])
    code, out, _ = run_runs(monkeypatch, capsys, str(first), "--run-statement", str(statement), "--format", "json")
    (shown,) = json.loads(out)["inputs"]
    assert code == ExitCode.COVERAGE_GAP
    assert shown["compared_with_the_run_list_for"] == []
    assert [each["reason"] for each in shown["not_compared"]] == ["no_run_list_held"]


def test_a_run_statement_of_a_month_with_a_run_list_says_which_one_it_was_compared_with(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = next(each for each in CHAIN_CASES if each["name"] == "six_run_lists_with_their_run_statements_and_records")
    trust_for(monkeypatch, case["trust_set"], [each["trust_set"] for each in case["run_statements"]])
    lists = [write_envelope(tmp_path, f"list-{i}.json", each) for i, each in enumerate(case["run_lists"])]
    statement = write_envelope(tmp_path, "statement.json", case["run_statements"][0]["envelope"])
    code, out, _ = run_runs(monkeypatch, capsys, *map(str, lists), "--run-statement", str(statement))
    assert code == ExitCode.OK
    assert f"{statement} (run statement): compared with the run list for 2026-" in out


def test_a_record_of_a_run_the_tool_opened_is_not_compared_with_any_run_list() -> None:
    document = json.loads((RUN_LISTS_VECTORS / "records" / "iac" / "local_run_runtime_check.json").read_text())
    car = CAR.model_validate(document)
    coverage = record_coverage("car.json", car, {})
    assert [each.reason for each in coverage.not_compared] == ["run_not_opened_by_the_server"]
    assert coverage.compared_months == ()


def test_a_revoked_key_run_list_is_warned_about_before_what_it_says(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = next(each for each in REFUSED if each["refused"] == "key_revoked")
    trust_for(monkeypatch, case["trust_set"])
    path = write_envelope(tmp_path, "run-list.json", case["envelope"])
    _, out, _ = run_runs(monkeypatch, capsys, str(path))
    assert out.index("a re-issued run list may exist") < out.index("Content digest:")
    assert "signed with a revoked key, read only to compare, never relied on" in out


def test_a_run_statement_that_does_not_hold_exits_9(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = next(each for each in CHAIN_CASES if each["name"] == "six_run_lists_with_their_run_statements_and_records")
    trust_for(monkeypatch, case["trust_set"], [each["trust_set"] for each in case["run_statements"]])
    envelope = json.loads(json.dumps(case["run_statements"][0]["envelope"]))
    signature = envelope["signatures"][0]["sig"]
    envelope["signatures"][0]["sig"] = ("A" if signature[0] != "A" else "B") + signature[1:]
    statement = write_envelope(tmp_path, "statement.json", envelope)
    list_file = write_envelope(tmp_path, "list.json", case["run_lists"][0])
    code, out, _ = run_runs(monkeypatch, capsys, str(list_file), "--run-statement", str(statement), "--format", "json")
    (refused,) = json.loads(out)["refused_inputs"]
    assert code == ExitCode.INTEGRITY_FAILED
    assert refused["reason"] in RUN_STATEMENT_DOES_NOT_HOLD


def test_each_list_counts_the_runs_that_ended_with_a_statement_and_those_still_open(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_for(monkeypatch, "development")
    _, out, _ = run_runs(monkeypatch, capsys, str(case_file(VALID[0]["file"])), "--format", "json")
    (shown,) = json.loads(out)["run_lists"]
    assert (shown["ended_with_a_statement"], shown["still_open"]) == (0, 2)
    assert shown["ended_with_no_statement"]["contract_cannot_state_the_run"]["count"] == 1


def test_run_statements_given_with_run_lists_of_another_organization_are_not_compared_and_the_exit_stays_9(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = next(each for each in CHAIN_CASES if each["name"] == "six_run_lists_with_their_run_statements_and_records")
    trust_for(monkeypatch, case["trust_set"], [each["trust_set"] for each in case["run_statements"]])
    list_file = write_envelope(tmp_path, "list.json", case["run_lists"][0])
    statement = write_envelope(tmp_path, "statement.json", case["run_statements"][0]["envelope"])
    other = "d5c3a9e1-3f58-4d6a-b7c0-1e8d5a2f9c46"
    code, out, _ = run_runs(
        monkeypatch, capsys, str(list_file), "--run-statement", str(statement), "--format", "json", organization=other
    )
    (shown,) = json.loads(out)["inputs"]
    assert code == ExitCode.INTEGRITY_FAILED
    assert [each["reason"] for each in shown["not_compared"]] == ["no_run_list_held"]


def test_a_record_with_no_time_from_the_server_is_not_compared_and_says_why() -> None:
    document = json.loads((RUN_LISTS_VECTORS / "records" / "image" / "tracked_run_build.json").read_text())
    car = CAR.model_validate(document)
    # The contract refuses a record of a run the server opened that holds no server time, so a record is built that
    # the reader would never accept, to show that this check does not rely on that rule.
    stages = {
        stage: entry.model_copy(
            update={"reference_time": ReferenceTime(value="2026-11-10T08:30:00.000Z", source="runner_clock")}
        )
        for stage, entry in car.stages.items()
    }
    coverage = record_coverage("car.json", car.model_copy(update={"stages": stages}), {})
    (missed,) = coverage.not_compared
    assert (missed.month, missed.reason) == (None, "record_holds_no_time_from_the_server")
    assert missed.sentence == "The record holds no time from the server, so the CLI cannot choose a month."


def test_a_month_whose_run_list_names_no_runs_is_not_compared_and_says_why() -> None:
    # No shipped statement or record falls in the month that has too many runs, so the month of a shipped record is
    # paired with that month's shipped run list.
    document = json.loads((RUN_LISTS_VECTORS / "records" / "iac" / "tracked_run_post_verify.json").read_text())
    envelope = json.loads(case_file("run_lists/2026-11.json").read_text())
    too_many = read_run_list_statement(base64.b64decode(envelope["payload"]))
    assert too_many.predicate.listing == "too_many_runs_to_list"
    held = {"2026-09-01T00:00:00Z": too_many}
    coverage = record_coverage("car.json", CAR.model_validate(document), held)
    (missed,) = coverage.not_compared
    assert (missed.month, missed.reason) == ("2026-09", "too_many_runs_to_list")
    assert "names no runs" in missed.sentence


def test_run_lists_with_no_signing_keys_file_are_a_usage_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = run_runs(monkeypatch, capsys, str(case_file(VALID[0]["file"])))
    assert code == ExitCode.USAGE_ERROR and out == ""
    assert "--signing-keys-file or ILTERO_SIGNING_KEYS_FILE" in " ".join(err.split())
