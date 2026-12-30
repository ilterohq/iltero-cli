"""What a unit says about the other accepted records of its unit, in text and in JSON."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, cast

from iltero_schemas.audit_package import OtherRecordProblem, UnitRecordsGiven
from iltero_schemas.audit_package.reasons import OTHER_RECORD_IS_ANOTHER_RECORD
from iltero_schemas.models.common.report_unit_records import MAX_UNIT_RECORDS, UnitRecordsFinding

from iltero.assurance.car.audit_package.other_records import OtherRecords
from iltero.assurance.car.audit_package.render_other_records import (
    CONFLICTING_UPLOADS_SENTENCES,
    NO_FOLDER_SENTENCES,
    NOT_GIVEN_SENTENCES,
    NOT_READ_SENTENCES,
    UNIT_FAILS,
    UNIT_NOT_FULLY_CHECKED,
    other_records_json,
    other_records_lines,
)
from iltero.assurance.car.audit_package.unit_result import UnitResult

MINE = "sha256:" + "f" * 64
GIVEN, WRONG, UNREAD = ("sha256:" + each * 64 for each in "123")
SENTENCE = f"The file given for the record {WRONG} holds another record, so it is not that record."


def _ref(stage: str, digest: str) -> dict[str, str]:
    return {"stage": stage, "digest": digest}


def _unit(
    *,
    not_given: bool = False,
    wrong: bool = False,
    not_read: bool = False,
    compared: int = 1,
    folder_given: bool = True,
    uploads: int = 0,
    state: str = "verified",
) -> UnitResult:
    others = [
        {
            "digest": f"sha256:{n:064x}",
            "under_verification": False,
            "listed_by_the_run_statement": True,
            "counts_at_a_stage": True,
        }
        for n in range(100, 100 + compared)
    ]
    mine = {
        "digest": MINE,
        "under_verification": True,
        "listed_by_the_run_statement": True,
        "counts_at_a_stage": True,
    }
    finding = UnitRecordsFinding.model_validate(
        {
            "compared": [mine, *others],
            "disagreements": [],
            "accepted_records_not_given": [_ref("plan", GIVEN)] if not_given else [],
            "accepted_records_with_a_wrong_file": [_ref("pre_deploy", WRONG)] if wrong else [],
            "accepted_records_not_read": [_ref("post_deploy", UNREAD)] if not_read else [],
        }
    )
    problems = (OtherRecordProblem(OTHER_RECORD_IS_ANOTHER_RECORD, SENTENCE, WRONG),) if wrong else ()
    found = OtherRecords(UnitRecordsGiven((), (), (), problems), folder_given, uploads)
    report = SimpleNamespace(verification=SimpleNamespace(unit_records=finding, trust_root=object()))
    return UnitResult("u", cast(Any, state), cast(Any, None), report=cast(Any, report), other_records=found)


def test_a_record_not_given_is_named_with_its_stage_and_the_unit_is_said_not_fully_checked() -> None:
    lines = other_records_lines(_unit(not_given=True))
    assert NOT_GIVEN_SENTENCES[0].format(records=f"{GIVEN} (stage plan)") in lines
    assert lines[-1] == UNIT_NOT_FULLY_CHECKED


def test_a_wrong_file_is_said_with_the_contract_s_sentence_and_the_unit_is_said_to_fail() -> None:
    lines = other_records_lines(_unit(wrong=True))
    assert SENTENCE in lines
    assert lines[-1] == UNIT_FAILS


def test_a_record_left_unread_is_named_with_the_limit() -> None:
    lines = other_records_lines(_unit(not_read=True))
    assert NOT_READ_SENTENCES[0].format(limit=MAX_UNIT_RECORDS, records=f"{UNREAD} (stage post_deploy)") in lines
    assert lines[-1] == UNIT_NOT_FULLY_CHECKED


def test_a_wrong_file_beside_a_missing_record_ends_with_the_sentence_that_the_unit_fails() -> None:
    lines = other_records_lines(_unit(not_given=True, wrong=True))
    assert lines[-1] == UNIT_FAILS
    assert UNIT_NOT_FULLY_CHECKED not in lines


def test_a_unit_that_compared_no_other_record_does_not_say_the_records_agree_when_some_were_not_given() -> None:
    lines = other_records_lines(_unit(not_given=True, compared=0))
    assert not any("It was compared with" in line for line in lines)
    assert lines[-1] == UNIT_NOT_FULLY_CHECKED


def test_a_unit_that_compared_no_other_record_does_not_say_the_records_agree_when_a_file_is_wrong() -> None:
    lines = other_records_lines(_unit(wrong=True, compared=0))
    assert not any("It was compared with" in line for line in lines)
    assert lines[-1] == UNIT_FAILS


def test_a_run_given_no_folder_says_so_instead_of_saying_the_record_is_not_among_the_files() -> None:
    lines = other_records_lines(_unit(not_given=True, folder_given=False))
    assert NO_FOLDER_SENTENCES[0].format(records=f"{GIVEN} (stage plan)") in lines
    assert not any("not among the files" in line for line in lines)


def test_a_unit_that_fails_for_another_reason_ends_with_the_sentence_that_it_fails_beside_a_missing_record() -> None:
    lines = other_records_lines(_unit(not_given=True, state="does_not_verify"))
    assert lines[-1] == UNIT_FAILS
    assert UNIT_NOT_FULLY_CHECKED not in lines


def test_a_unit_whose_statement_lists_conflicting_uploads_says_they_are_not_compared_and_do_not_count() -> None:
    one = other_records_lines(_unit(uploads=1))
    many = other_records_lines(_unit(uploads=3))
    assert CONFLICTING_UPLOADS_SENTENCES[0].format(count=1) in one
    assert CONFLICTING_UPLOADS_SENTENCES[1].format(count=3) in many
    assert "3 uploads that conflicted with a record that counts" in "".join(many)


def test_a_unit_whose_statement_lists_no_conflicting_upload_says_nothing_of_them() -> None:
    assert not any("conflicted" in line for line in other_records_lines(_unit(uploads=0)))


def test_the_json_counts_the_conflicting_uploads_of_the_run_statement() -> None:
    assert cast(dict[str, Any], other_records_json(_unit(uploads=2)))["conflicting_uploads"] == 2
    assert cast(dict[str, Any], other_records_json(_unit()))["conflicting_uploads"] == 0


def test_a_unit_with_every_accepted_record_compared_says_how_many_agreed_and_nothing_more() -> None:
    assert other_records_lines(_unit(compared=2)) == [
        "It was compared with 2 other records of its unit and run. They agree."
    ]


def test_the_json_of_the_other_records_names_each_record_by_its_stage_and_digest() -> None:
    found = cast(dict[str, Any], other_records_json(_unit(not_given=True, wrong=True, not_read=True, compared=2)))
    assert set(found) == {
        "other_accepted_records",
        "compared",
        "conflicting_uploads",
        "not_given",
        "wrong_files",
        "not_read",
        "notes",
        "disagreements_that_do_not_fail",
    }
    assert found["other_accepted_records"] == 5
    assert found["compared"] == 2
    assert found["not_given"] == [{"stage": "plan", "digest": GIVEN}]
    assert found["wrong_files"] == [{"stage": "pre_deploy", "digest": WRONG, "reason": OTHER_RECORD_IS_ANOTHER_RECORD}]
    assert found["not_read"] == [{"stage": "post_deploy", "digest": UNREAD}]
    assert SENTENCE in found["notes"]
    assert found["disagreements_that_do_not_fail"] == []


def test_the_json_of_a_comparison_that_was_not_made_is_null() -> None:
    assert other_records_json(cast(UnitResult, SimpleNamespace(report=None, other_records=None))) is None
