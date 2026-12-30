"""The reports of the contract's vectors that compare a record with the other records of its unit and run."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from iltero_schemas.audit_package import UnitRecordsGiven
from iltero_schemas.models.common.report_trust import WITH_A_PROBLEM_REASONS
from iltero_schemas.models.common.report_unit_records import UnitRecordsFinding
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_reports import REPORT_VECTORS, report_source, vector_reader_signing_keys_file
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys
from iltero_schemas.vectors.vector_signing_keys import vector_signing_keys

from iltero.assurance.car.audit_package.other_records import OtherRecords, exit_code_of
from iltero.assurance.car.audit_package.render_other_records import (
    WITH_A_RECORD_THAT_DOES_NOT_COUNT,
    other_records_lines,
)
from iltero.assurance.car.audit_package.unit_result import UnitResult
from iltero.assurance.car.records_to_compare import RecordsToCompare
from iltero.assurance.car.verified import verify_record
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.unit.assurance.car.runtime_vector_helpers import record_of

_REPORTS = Path(str(VECTORS)) / "reports"
_WITH_OTHER_RECORDS = {
    name: source
    for name, source in REPORT_VECTORS.items()
    if source.get("other_records") or source["every_accepted_record_required"]
}
# A report whose record is built by a run statement case, from files the vectors do not lay out as a record folder, and
# one whose record is read without the files of its runtime check, which the runtime check vectors cover.
_NOT_FROM_A_SAMPLE_RECORD = {
    name
    for name, source in _WITH_OTHER_RECORDS.items()
    if "vector" not in source["record"] or source.get("without_evaluation_files")
}
_CASES = sorted(set(_WITH_OTHER_RECORDS) - _NOT_FROM_A_SAMPLE_RECORD)
_DISAGREE = "records_of_the_unit_disagree"
_NOTHING_LEFT_OUT = OtherRecords(UnitRecordsGiven((), (), (), ()), False, 0)


def _short(name: str) -> str:
    return name.removeprefix("verification_report_").removesuffix(".json").split("/")[-1]


def _verified(name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """What the CLI's verify path reports for the record of the report ``name``, given the other records it names."""
    source = _WITH_OTHER_RECORDS[name]
    given = report_source(name.split("/")[0], source)
    keys = vector_signing_keys() if given.statement is None else run_statement_vector_keys()
    trusted = vector_reader_signing_keys_file(keys)
    trust_keys(monkeypatch, trusted.keys)
    record = record_of(source["record"]["vector"].removesuffix(".json"), tmp_path)
    return verify_record(
        record,
        signing_keys_source(),
        given.statement,
        cited_files_hold=True,
        compare_with=RecordsToCompare(
            given.other_records,
            given.every_accepted_record_required,
            given.records_given_with_a_wrong_file,
            given.records_not_read,
        ),
    )


def _expected(name: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((_REPORTS / name).read_text(encoding="utf-8"))
    return document


def test_the_reports_that_need_other_records_are_all_covered() -> None:
    assert len(_WITH_OTHER_RECORDS) == 21
    assert len(_CASES) == 12
    assert _NOT_FROM_A_SAMPLE_RECORD <= set(_WITH_OTHER_RECORDS)


@pytest.mark.parametrize("name", _CASES, ids=_short)
def test_the_report_of_a_record_compared_with_other_records_is_the_contract_s(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    verified = _verified(name, tmp_path, monkeypatch)
    assert verified.problems == ()
    found = verified.verification.model_dump(mode="json", by_alias=True)
    expected = _expected(name)
    assert {key: value for key, value in found.items() if key != "metadata"} == {
        key: value for key, value in expected.items() if key != "metadata"
    }


@pytest.mark.parametrize("name", _CASES, ids=_short)
def test_a_record_fails_with_exit_9_exactly_when_the_contract_gives_a_reason_with_a_problem(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    verified = _verified(name, tmp_path, monkeypatch)
    reason = _expected(name)["trust_level"]["reason"]
    assert verified.verification.trust_level.reason == reason
    assert (verified.exit_code is ExitCode.INTEGRITY_FAILED) is (reason in WITH_A_PROBLEM_REASONS)


_EXIT_OF_THE_OTHER_RECORDS = {
    "tracked_run_deploy_with_every_accepted_record_of_its_unit_given": ExitCode.OK,
    "tracked_run_deploy_with_an_accepted_record_of_its_unit_not_given": ExitCode.COVERAGE_GAP,
    "tracked_run_deploy_with_no_other_accepted_record_of_its_unit_given": ExitCode.COVERAGE_GAP,
    "tracked_run_deploy_with_a_wrong_file_given_for_an_accepted_record": ExitCode.INTEGRITY_FAILED,
    "tracked_run_deploy_with_more_accepted_records_of_its_unit_than_a_verifier_reads": ExitCode.COVERAGE_GAP,
    "tracked_run_deploy_disagreeing_and_missing_an_accepted_record": ExitCode.COVERAGE_GAP,
    "tracked_run_deploy_without_requiring_every_accepted_record_of_its_unit": ExitCode.OK,
}


@pytest.mark.parametrize("name", sorted(_EXIT_OF_THE_OTHER_RECORDS))
def test_the_exit_code_of_the_other_records_follows_the_lists_of_the_contract_s_report(name: str) -> None:
    """A file given for an accepted record that is not that record exits 9. An accepted record that was not given, or
    was left unread, exits 6. A report that does not require every accepted record changes nothing."""
    (file,) = [each for each in _REPORTS.glob("**/*.json") if each.name == f"verification_report_{name}.json"]
    document = json.loads(file.read_text(encoding="utf-8"))["unit_records"]
    assert exit_code_of(UnitRecordsFinding.model_validate(document)) is _EXIT_OF_THE_OTHER_RECORDS[name]


def test_a_report_without_a_comparison_changes_no_exit_code() -> None:
    assert exit_code_of(None) is ExitCode.OK


def test_a_record_that_agrees_with_the_other_records_of_its_unit_keeps_its_trust_level(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = "image/verification_report_tracked_run_deploy_with_the_records_written_after_its_earlier_stages.json"
    verified = _verified(name, tmp_path, monkeypatch)
    found = verified.verification.unit_records
    assert len(found.compared) == 3
    assert found.disagreements == []
    assert verified.verification.trust_level.level == "policy_enforced"
    assert verified.exit_code is ExitCode.OK


def test_under_a_run_statement_a_disagreement_with_a_record_it_does_not_accept_does_not_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = "image/verification_report_tracked_run_deploy_with_an_earlier_record_whose_project_directory_differs.json"
    verified = _verified(name, tmp_path, monkeypatch)
    found = verified.verification.unit_records
    assert found.disagreements
    assert [each.listed_by_the_run_statement for each in found.compared if not each.under_verification] == [False]
    assert verified.verification.trust_level.reason == "run_statement"
    assert verified.exit_code is ExitCode.OK


def test_a_disagreement_without_a_run_statement_fails_the_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = "image/verification_report_local_run_deploy_with_an_earlier_record_whose_project_directory_differs.json"
    verified = _verified(name, tmp_path, monkeypatch)
    assert verified.verification.trust_level.reason == _DISAGREE
    assert verified.exit_code is ExitCode.INTEGRITY_FAILED


def _lines(name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    unit = SimpleNamespace(
        report=_verified(name, tmp_path, monkeypatch), other_records=_NOTHING_LEFT_OUT, exit_code=ExitCode.OK
    )
    return other_records_lines(cast(UnitResult, unit))


def test_the_lines_under_a_record_say_how_many_records_agreed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    name = "image/verification_report_tracked_run_deploy_with_the_records_written_after_its_earlier_stages.json"
    assert _lines(name, tmp_path, monkeypatch) == [
        "It was compared with 2 other records of its unit and run. They agree."
    ]


def _compared(digest: str, under_verification: bool, counts: bool) -> dict[str, Any]:
    return {
        "digest": digest,
        "under_verification": under_verification,
        "listed_by_the_run_statement": True,
        "counts_at_a_stage": counts,
    }


def test_the_lines_say_when_a_disagreement_is_between_other_records_and_does_not_fail_the_record() -> None:
    """Two other records disagree with each other, and the record under verification agrees with both."""
    mine, first, second = ("sha256:" + each * 64 for each in "abc")
    compared = [
        _compared(mine, True, True),
        _compared(first, False, True),
        _compared(second, False, True),
    ]
    disagreement = {
        "reason": "carried_stage_differs",
        "stage": "plan",
        "part": None,
        "affected": 1,
        "record": first,
        "reference": second,
        "reference_counts": True,
        "sentence": "Records a and b hold the plan stage differently.",
    }
    found = UnitRecordsFinding.model_validate(
        {
            "compared": compared,
            "disagreements": [disagreement],
            "accepted_records_not_given": None,
            "accepted_records_with_a_wrong_file": None,
            "accepted_records_not_read": None,
        }
    )
    assert not found.fails_the_record(True)
    verification = SimpleNamespace(unit_records=found, trust_root=object())
    unit = SimpleNamespace(
        report=SimpleNamespace(verification=verification), other_records=_NOTHING_LEFT_OUT, exit_code=ExitCode.OK
    )
    assert other_records_lines(cast(UnitResult, unit)) == [
        "It was compared with 2 other records of its unit and run. These records disagree:",
        "- Records a and b hold the plan stage differently.",
        "  This disagreement is between other records, so it does not fail this record.",
    ]


def test_the_lines_do_not_say_a_disagreement_with_an_accepted_record_does_not_fail_the_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = "image/verification_report_local_run_deploy_with_an_earlier_record_whose_project_directory_differs.json"
    assert not any("does not fail this record" in line for line in _lines(name, tmp_path, monkeypatch))


def test_a_record_whose_unit_lists_no_other_record_has_no_line_under_it() -> None:
    unit = SimpleNamespace(report=None, other_records=_NOTHING_LEFT_OUT, exit_code=ExitCode.OK)
    assert other_records_lines(cast(UnitResult, unit)) == []


def test_the_lines_say_when_a_disagreement_is_with_a_record_that_does_not_count_and_does_not_fail_the_record() -> None:
    mine, other = "sha256:" + "a" * 64, "sha256:" + "b" * 64
    disagreement = {
        "reason": "carried_stage_differs",
        "stage": "plan",
        "part": None,
        "affected": 1,
        "record": other,
        "reference": mine,
        "reference_counts": True,
        "sentence": "Records a and b hold the plan stage differently.",
    }
    found = UnitRecordsFinding.model_validate(
        {
            "compared": [_compared(mine, True, True), _compared(other, False, False)],
            "disagreements": [disagreement],
            "accepted_records_not_given": None,
            "accepted_records_with_a_wrong_file": None,
            "accepted_records_not_read": None,
        }
    )
    assert not found.fails_the_record(True)
    verification = SimpleNamespace(unit_records=found, trust_root=object())
    unit = SimpleNamespace(
        report=SimpleNamespace(verification=verification), other_records=_NOTHING_LEFT_OUT, exit_code=ExitCode.OK
    )
    assert other_records_lines(cast(UnitResult, unit))[-1] == f"  {WITH_A_RECORD_THAT_DOES_NOT_COUNT}"
