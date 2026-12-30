"""How a reader gets the evaluations of a runtime check's record, which lists none: its rows, its files, its listing."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, RUNTIME_RECORD_LISTS_NO_EVENTS
from iltero_schemas.models.common.kept_files import NO_EVALUATION_FILES
from iltero_schemas.models.common.numbered_files import FileNotGiven
from iltero_schemas.models.common.scanners import ScannerRequirement
from iltero_schemas.models.iac.runtime_evaluation_files import EVALUATION_FILE_REF_ID_FOLDER
from iltero_schemas.models.iac.runtime_evaluation_reading import IgnoreEvaluations, check_evaluations
from iltero_schemas.models.iac.runtime_record_rows import record_rows, row_events
from iltero_schemas.models.iac.runtime_resolution_files import RESOLUTION_FILE_REF_ID_FOLDER
from iltero_schemas.models.iac.runtime_resolution_reading import read_resolutions
from pydantic import ValidationError

from iltero.assurance.car import replay as replay_module
from iltero.assurance.car.claims import NO_ASSERTIONS
from iltero.assurance.car.kept_bundles import event_bundle_problems
from iltero.assurance.car.kept_files import record_kept_files
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.record_evaluations import (
    evaluates_nothing,
    failed_and_undecided_totals,
    listed_runtime_events,
    stage_results,
)
from iltero.assurance.car.record_package import write_record_package
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.replay import replay
from iltero.assurance.car.report.collect import build_report
from iltero.assurance.car.report.location import UnitLocation
from iltero.assurance.car.report.model import FindingList, Paragraph
from iltero.assurance.car.report.rechecked import not_rechecked
from iltero.assurance.car.report.sarif import render_sarif
from iltero.assurance.car.report.scanners import scanner_lines, scanner_setup_lines
from iltero.assurance.car.report.sections import _executor, without_a_subject
from iltero.assurance.car.report.summary import assemble_summary, render_summary
from iltero.assurance.car.report.text import NOT_RECORDED
from iltero.assurance.car.report.words import EXECUTOR_PROVIDERS, EXECUTOR_TYPES, words
from iltero.assurance.car.verified import verify_record
from iltero.assurance.car.verify import check_record, written_by_hand
from iltero.assurance.iac.runtime.kept_files import CitedRuntimeFiles
from iltero.assurance.iac.runtime.report import IacRuntimeCheckReport
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.car.collected_events import collected_events
from tests.unit.assurance.car.runtime_vector_helpers import LOCAL, TRACKED, record_of, trusting_the_vector_keys
from tests.unit.assurance.car.test_runtime_check_vectors import _RUNTIME_RECORDS

FAILED_AND_MISSED = "iac/tracked_run_runtime_check_failed_and_missed_instance"
EVERY_RUNTIME_RECORD = sorted(_RUNTIME_RECORDS)


def _change(record: Record) -> IacRuntimeCheck:
    assert isinstance(record.car.change, IacRuntimeCheck)
    return record.car.change


def _evaluation_files(record: Record) -> list[Path]:
    return [
        record.root / ref.path
        for ref in record.car.evidence_refs
        if ref.ref_id.startswith(EVALUATION_FILE_REF_ID_FOLDER)
    ]


def test_the_evaluations_of_a_runtime_record_are_counted_from_its_files_and_the_record_lists_no_event(
    tmp_path: Path,
) -> None:
    record = record_of(TRACKED, tmp_path)
    events = collected_events(record)
    assert len(events) == _change(record).evaluations.count > 0
    assert record.car.events is None and record.car.events_if_listed == []
    with pytest.raises(ValueError, match=RUNTIME_RECORD_LISTS_NO_EVENTS):
        record.car.listed_events  # noqa: B018


def test_a_file_that_is_missing_from_a_runtime_record_is_listed_as_not_given_by_the_checks_of_the_record(
    tmp_path: Path,
) -> None:
    record = record_of(TRACKED, tmp_path)
    missing = _evaluation_files(record)[0]
    missing.unlink()
    problems = check_record(record, signing_keys_source()).problems
    named = missing.relative_to(record.root).as_posix()
    assert any(isinstance(each.message, FileNotGiven) and str(each.where) == named for each in problems)


def test_the_listed_events_of_a_runtime_record_are_those_that_did_not_pass(tmp_path: Path) -> None:
    record = record_of(FAILED_AND_MISSED, tmp_path)
    listed = listed_runtime_events(record.car)
    assert listed and {event.evaluation.status for event in listed} <= {"fail", "error", "unknown", "not_evaluated"}
    assert len(listed) == len(_change(record).evaluations.failed_or_undecided)


def test_a_record_that_lists_no_event_evaluates_nothing_only_when_its_count_is_zero(tmp_path: Path) -> None:
    record = record_of(LOCAL, tmp_path)
    assert evaluates_nothing(record.car) is False
    empty = _change(record).evaluations.model_copy(update={"count": 0})
    assert evaluates_nothing(
        record.car.model_copy(update={"change": _change(record).model_copy(update={"evaluations": empty})})
    )


def test_a_runtime_record_whose_count_says_none_while_its_rows_count_some_is_refused_by_the_contract(
    tmp_path: Path,
) -> None:
    record = record_of(LOCAL, tmp_path)
    assert record_rows(record.car)
    document = json.loads(json.dumps(record.document))
    document["change"]["evaluations"]["count"] = 0
    with pytest.raises(ValidationError):
        CAR.model_validate(document)


def test_the_claims_of_a_runtime_record_do_not_say_it_has_no_assertions(tmp_path: Path) -> None:
    record = record_of(LOCAL, tmp_path)
    claims = {
        claim.key: claim.value
        for claim in verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).claims
    }
    assert claims["coverage"] != NO_ASSERTIONS


def test_replay_of_a_runtime_record_does_not_say_it_carries_no_evaluation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = record_of(LOCAL, tmp_path)

    class ReachedError(Exception):
        pass

    def stop(*_: object) -> None:
        raise ReachedError

    monkeypatch.setattr(replay_module, "rederive", stop)
    with pytest.raises(ReachedError):
        replay(
            record.source,
            lambda sandbox: None,
            None,
            work_dir=tmp_path / "work",
            base=tmp_path,
            allow_different_evaluator=False,
            signing_keys_source=signing_keys_source(),
        )


@pytest.mark.parametrize("name", EVERY_RUNTIME_RECORD)
def test_stage_results_of_a_runtime_record_come_from_its_rows(name: str, tmp_path: Path) -> None:
    record = record_of(name, tmp_path)
    rows = record_rows(record.car)
    assert rows is not None
    expected = [(row.assertion.id, outcome.status) for row in rows for outcome in row.outcomes]
    assert stage_results(record.car, Stage.RUNTIME) == expected
    assert stage_results(record.car, Stage.PLAN) == []
    assert {status for _, status in expected} == {event.evaluation.status for event in collected_events(record)}


@pytest.mark.parametrize("name", EVERY_RUNTIME_RECORD)
def test_the_assertions_without_a_subject_of_a_runtime_record_come_from_its_rows(name: str, tmp_path: Path) -> None:
    record = record_of(name, tmp_path)
    undecided = {
        f"{event.assertion.id}@{event.assertion.version}"
        for event in collected_events(record)
        if event.evaluation.status != "not_applicable"
    }
    counts = record.car.stages[Stage.RUNTIME].coverage.subjects_per_assertion
    expected = [key for key, count in counts.items() if count == 0 and key not in undecided]
    assert without_a_subject(record.car, Stage.RUNTIME) == expected


@pytest.mark.parametrize("name", EVERY_RUNTIME_RECORD)
def test_readers_of_row_events_read_only_what_the_rows_fill(name: str, tmp_path: Path) -> None:
    record = record_of(name, tmp_path)
    car = record.car
    events = row_events(car)
    assert len(events) == len(record_rows(car) or [])
    rows = record_rows(car) or []
    assert all(event.evaluation.stage is Stage.RUNTIME for event in events)
    assert [event.provenance.assertion_source for event in events] == [row.assertion_source for row in rows]
    # Every reader that takes the rows' events as the events of the record runs on every runtime record.
    assert written_by_hand(car) == set()
    assert isinstance(scanner_setup_lines(car), list)
    assert isinstance(scanner_lines(car), list)


def test_the_report_of_a_runtime_record_lists_only_the_evaluations_the_record_lists(tmp_path: Path) -> None:
    record = record_of(FAILED_AND_MISSED, tmp_path)
    report = build_report(
        record,
        verify_record(record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE),
        list_names=False,
    )
    listed = _change(record).evaluations.failed_or_undecided
    shown = [finding for block in _blocks(report) if isinstance(block, FindingList) for finding in block.findings]
    assert shown and len(shown) <= len(listed)


def _blocks(report: Any) -> list[Any]:
    return [block for section in report.sections for block in section.blocks]


def test_a_record_that_lists_some_of_the_evaluations_that_did_not_pass_says_how_many(tmp_path: Path) -> None:
    record = record_of(LOCAL, tmp_path)
    change = _change(record)
    total = len(change.evaluations.failed_or_undecided)
    assert total > 0
    assert not [line for line in IacRuntimeCheckReport().uncertain(record.car) if "evaluation files hold" in line]
    shorter = change.evaluations.model_copy(update={"failed_or_undecided": change.evaluations.failed_or_undecided[:1]})
    car = record.car.model_copy(update={"change": change.model_copy(update={"evaluations": shorter})})
    assert (
        f"The record lists 1 of the {total} evaluations that failed or were not decided. "
        "The evaluation files hold the rest."
    ) in IacRuntimeCheckReport().uncertain(car)


def test_the_evaluation_files_of_a_record_are_given_to_the_contract_one_at_a_time(tmp_path: Path) -> None:
    record = record_of(TRACKED, tmp_path)
    files = record_kept_files(record).evaluation_files
    kept = record_kept_files(record)
    assert isinstance(files, CitedRuntimeFiles) and isinstance(kept.resolution_files, CitedRuntimeFiles)
    resolutions = read_resolutions(record.car, _change(record), kept)
    checked = check_evaluations(record.car, _change(record), kept, IgnoreEvaluations(), resolutions)
    assert resolutions.files_read == "complete"
    assert checked.problems == [] and checked.files_read == "complete"


def test_the_files_of_a_record_that_is_not_a_runtime_checks_are_none() -> None:
    assert NO_EVALUATION_FILES == {}


@pytest.mark.parametrize("name", [LOCAL, TRACKED])
def test_a_packaged_runtime_record_verifies_and_a_removed_evaluation_file_fails_it_with_exit_nine(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trusting_the_vector_keys(monkeypatch)
    record = record_of(name, tmp_path / "recorded")
    package = write_record_package(record.car, source_root=record.root, dest=tmp_path / "package").directory
    assert (
        verify_record(
            load_record(package), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )
    files = _evaluation_files(load_record(package))
    assert files
    files[0].unlink()
    result = verify_record(
        load_record(package), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert result.problems and result.exit_code is ExitCode.INTEGRITY_FAILED


def test_a_packaged_runtime_record_with_a_removed_resolution_file_fails_with_exit_nine_not_not_decided(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A package lists every file in its manifest, so a missing file is a failure, never an undecided record."""
    trusting_the_vector_keys(monkeypatch)
    record = record_of(TRACKED, tmp_path / "recorded")
    package = write_record_package(record.car, source_root=record.root, dest=tmp_path / "package").directory
    refs = [
        ref for ref in load_record(package).car.evidence_refs if ref.ref_id.startswith(RESOLUTION_FILE_REF_ID_FOLDER)
    ]
    assert refs
    (package / refs[0].path).unlink()
    result = verify_record(
        load_record(package), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert any(refs[0].path in problem.where for problem in result.problems)
    assert not result.not_decided
    assert result.exit_code is ExitCode.INTEGRITY_FAILED


def _requiring(record: Record, *tools: str) -> Any:
    scanners = record.car.stages[Stage.RUNTIME].scanners
    assert scanners is not None
    required = scanners.model_copy(
        update={"scanner_requirements": [ScannerRequirement(any_of=[tool]) for tool in tools]}
    )
    stage = record.car.stages[Stage.RUNTIME].model_copy(update={"scanners": required})
    return record.car.model_copy(update={"stages": {Stage.RUNTIME: stage}})


def test_a_required_scanner_that_decided_a_runtime_check_is_not_said_to_have_decided_none(tmp_path: Path) -> None:
    record = record_of(TRACKED, tmp_path)
    assert [row.scanner.engine for row in record_rows(record.car) or [] if row.scanner] == ["prowler"]
    none_decided = "no assertion in this record was decided with"
    assert not [line for line in scanner_setup_lines(_requiring(record, "prowler")) if none_decided in line]
    # A scanner no check used is still said not to have decided one.
    assert [line for line in scanner_setup_lines(_requiring(record, "checkov")) if none_decided in line]


def test_the_executed_by_row_of_a_runtime_record_is_the_executor_its_body_names(tmp_path: Path) -> None:
    record = record_of(TRACKED, tmp_path)
    executor = _change(record).evaluations.executor
    named = _executor(record)
    assert named != NOT_RECORDED
    assert executor.provider is None or words(EXECUTOR_PROVIDERS, str(executor.provider)) in named
    assert words(EXECUTOR_TYPES, str(executor.type)) in named
    assert record.car.events is None


def test_the_kept_files_of_a_record_that_is_not_a_runtime_checks_give_no_evaluation_file(tmp_path: Path) -> None:
    record = record_of("image/local_run_build", tmp_path)
    assert not isinstance(record.car.change, IacRuntimeCheck)
    assert dict(record_kept_files(record).evaluation_files) == {}


def test_a_runtime_record_names_no_bundle_this_cli_packed(tmp_path: Path) -> None:
    record = record_of(TRACKED, tmp_path)
    assert event_bundle_problems(record) == []
    assert all(event.provenance.bundle is None for event in collected_events(record))


def test_the_summary_of_a_runtime_record_that_lists_some_of_its_evaluations_counts_from_its_rows(
    tmp_path: Path,
) -> None:
    record = record_of(LOCAL, tmp_path)
    change = _change(record)
    total = len(change.evaluations.failed_or_undecided)
    shorter = change.evaluations.model_copy(update={"failed_or_undecided": change.evaluations.failed_or_undecided[:1]})
    car = record.car.model_copy(update={"change": change.model_copy(update={"evaluations": shorter})})
    report = build_report(
        record,
        verify_record(record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE),
        list_names=False,
    )
    text = assemble_summary(report, car, [], [])
    assert f"The record lists 1 of the {total} evaluations that failed or were not decided." in text
    assert f"{total} more evaluations are in the evaluation files." in text
    assert "in the full report." not in text.replace("`iltero record report` writes the full report.", "")


def test_the_sarif_of_a_runtime_record_that_lists_some_of_its_evaluations_says_so_in_a_note_that_fails_nothing(
    tmp_path: Path,
) -> None:
    record = record_of(LOCAL, tmp_path)
    change = _change(record)
    shorter = change.evaluations.model_copy(update={"failed_or_undecided": change.evaluations.failed_or_undecided[:1]})
    car = record.car.model_copy(update={"change": change.model_copy(update={"evaluations": shorter})})
    report = build_report(
        record,
        verify_record(record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE),
        list_names=False,
    )
    location = UnitLocation("database", "units/database", tmp_path, tmp_path)
    document = json.loads(render_sarif(report, car, location, {}))
    results = [
        result for run in document["runs"] for result in run["results"] if result["ruleId"] == "iltero/partial-list"
    ]
    assert len(results) == 1 and results[0]["level"] == "error"
    assert "The record lists 1 of the" in results[0]["message"]["text"]
    assert not [gap for gap in not_rechecked(car) if gap.rule_id == "iltero/partial-list"]
    whole = json.loads(render_sarif(report, record.car, location, {}))
    assert not [r for run in whole["runs"] for r in run["results"] if r["ruleId"] == "iltero/partial-list"]


def test_the_full_report_of_a_runtime_record_says_the_list_of_findings_is_partial_beside_the_list(
    tmp_path: Path,
) -> None:
    record = record_of(LOCAL, tmp_path)
    change = _change(record)
    shorter = change.evaluations.model_copy(update={"failed_or_undecided": change.evaluations.failed_or_undecided[:1]})
    car = record.car.model_copy(update={"change": change.model_copy(update={"evaluations": shorter})})
    report = build_report(
        dataclasses.replace(record, car=car),
        verify_record(record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE),
        list_names=False,
    )
    checked = next(section for section in report.sections if section.question == "What was checked?")
    paragraphs = [block.text for block in checked.blocks if isinstance(block, Paragraph)]
    assert any(text.startswith("The record lists 1 of the") for text in paragraphs)


def test_the_headings_of_the_summary_of_a_runtime_record_count_from_its_rows_when_the_list_is_cut(
    tmp_path: Path,
) -> None:
    record = record_of(LOCAL, tmp_path)
    change = _change(record)
    listed = change.evaluations.failed_or_undecided
    shorter = change.evaluations.model_copy(update={"failed_or_undecided": listed[:1]})
    car = record.car.model_copy(update={"change": change.model_copy(update={"evaluations": shorter})})
    cut = dataclasses.replace(record, car=car)
    text = render_summary(
        build_report(
            cut,
            verify_record(
                record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
            ),
            list_names=False,
        ),
        cut,
    )
    totals = failed_and_undecided_totals(car)
    assert totals is not None and sum(totals) > 1
    assert f"### ? {totals[1]} evaluations" in text
    assert f"The record lists 1 of the {sum(totals)} evaluations" in text
    assert f"{sum(totals) - 1} more evaluation" in text and "in the evaluation files." in text


def test_the_summary_of_a_runtime_record_that_lists_every_evaluation_names_no_evaluation_file(tmp_path: Path) -> None:
    record = record_of(LOCAL, tmp_path)
    report = build_report(
        record,
        verify_record(record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE),
        list_names=False,
    )
    assert "evaluation files" not in render_summary(report, record)
