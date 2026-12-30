"""Which other accepted records of a unit a record in an audit package is compared with, and its exit code."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from iltero_schemas.audit_package import MAX_OTHER_RECORD_BYTES, CitedFileNotHeld, CitedFiles
from iltero_schemas.audit_package.reasons import (
    OTHER_RECORD_FAILS_ITS_INTEGRITY_CHECKS,
    OTHER_RECORD_IS_ANOTHER_RECORD,
    OTHER_RECORD_NOT_A_RECORD,
    OTHER_RECORD_TOO_LARGE,
)
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.fields import RUN_STAGES
from iltero_schemas.models.common.report_unit_records import MAX_UNIT_RECORDS, ComparedRecord, UnitRecordsFinding
from iltero_schemas.models.common.run_statement import RunStatement
from iltero_schemas.statement import VerifiedRunStatement
from iltero_schemas.trust import SigningKey

from iltero.assurance.car.audit_package import unit_checks
from iltero.assurance.car.audit_package.given_folder import GivenFolder
from iltero.assurance.car.audit_package.other_records import exit_code_of, other_records_of
from iltero.assurance.car.audit_package.runs import _other_records
from iltero.assurance.car.audit_package.unit_readings import Checking, UnitRead
from iltero.assurance.car.audit_package.unit_result import UnitResult
from iltero.assurance.car.loaded_record import Record
from iltero.assurance.car.vulnerability_notes import NO_NOTES
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.car.audit_package.other_records_cases import (
    OTHER_DIRECTORY,
    another_directory,
    given_folder,
    hex_of,
    record_bytes,
    record_digest,
    sample_document,
    statement_listing,
    stored,
)
from tests.unit.assurance.car.audit_package.packages import SAMPLE_RUN

# The contract's module is named like the function the package re-exports, so it is found by its name.
_CONTRACT = sys.modules["iltero_schemas.audit_package.unit_records_given"]


def _own() -> CAR:
    return CAR.model_validate(sample_document())


def _packaged() -> Any:
    return SimpleNamespace(run_id=SAMPLE_RUN, record_files={}, other_record_files={})


def _verified(statement: Any) -> VerifiedRunStatement[SigningKey]:
    return VerifiedRunStatement(statement, b"", "sha256:" + "2" * 64, cast(SigningKey, None))


def _find(folder: GivenFolder | None, **listing: Any) -> Any:
    return other_records_of(_own(), _packaged(), _verified(statement_listing(**listing)), {}, folder)


def _held(tmp_path: Path, *documents: dict[str, Any]) -> GivenFolder:
    files = {name: data for document in documents for name, data in stored(record_bytes(document)).items()}
    return GivenFolder.open(given_folder(tmp_path, files))


def _holding(tmp_path: Path, files: dict[str, bytes]) -> GivenFolder:
    return GivenFolder.open(given_folder(tmp_path, files))


def test_a_record_that_counts_at_another_stage_is_compared(tmp_path: Path) -> None:
    other = another_directory()
    found = _find(_held(tmp_path, other), counting=[record_digest(other)])
    assert [car.subject.project_directory for car in found.found.records] == [OTHER_DIRECTORY]
    assert found.folder_given
    # The sample statement also lists a record that counts at the pre-deploy stage, which is not given.
    assert len(found.found.not_given) == 1


def test_a_replaced_record_is_compared_after_the_records_that_count(tmp_path: Path) -> None:
    replaced, counting = another_directory(), another_directory()
    counting["subject"]["project_directory"] = "counts"
    folder = _held(tmp_path, replaced, counting)
    found = _find(folder, counting=[record_digest(counting)], accepted=[record_digest(replaced)])
    assert [car.subject.project_directory for car in found.found.records] == ["counts", OTHER_DIRECTORY]


def test_a_conflicting_upload_is_never_asked_for(tmp_path: Path) -> None:
    upload = another_directory()
    own = record_digest(sample_document())
    folder = _held(tmp_path, upload)
    found = _find(folder, counting=[own] * 3, conflicting=[record_digest(upload)])
    assert found.found.records == ()
    assert found.found.not_given == ()
    assert folder.keys_read == frozenset()


def test_an_accepted_record_that_is_not_in_the_folder_is_not_given(tmp_path: Path) -> None:
    digest = "sha256:" + "a" * 64
    own = record_digest(sample_document())
    found = _find(_holding(tmp_path, {}), counting=[own] * 3, accepted=[digest])
    assert found.found.not_given == (digest,)
    assert found.found.digests_of_wrong_files == ()


def test_a_run_given_no_folder_gives_no_record() -> None:
    found = _find(None)
    assert not found.folder_given
    assert found.found.records == ()
    assert len(found.found.not_given) == 2


def test_the_record_under_verification_is_never_compared_with_itself(tmp_path: Path) -> None:
    own = sample_document()
    folder = _held(tmp_path, own)
    found = _find(folder, counting=[record_digest(own)])
    assert found.found.records == ()
    assert record_digest(own) not in found.found.not_given
    assert folder.keys_read == frozenset()


def test_the_given_folder_is_read_only_at_the_keys_of_the_accepted_records(tmp_path: Path) -> None:
    other, unlisted = another_directory(), another_directory()
    unlisted["subject"]["project_directory"] = "not/listed"
    folder = _held(tmp_path, other, unlisted)
    _find(folder, counting=[record_digest(other)])
    assert folder.keys_read == {f"{SAMPLE_RUN}/{hex_of(record_digest(other))}/car.json"}


def test_a_given_file_at_another_path_is_never_read_as_a_record(tmp_path: Path) -> None:
    other = another_directory()
    digest = record_digest(other)
    folder = _holding(
        tmp_path,
        {
            "record.json": record_bytes(other),
            f"{hex_of(digest)}.json": record_bytes(other),
            f"{hex_of(digest)}/other.json": record_bytes(other),
        },
    )
    found = _find(folder, counting=[digest])
    assert found.found.records == ()
    assert folder.keys_read == frozenset()


def _digest_of(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _wrong_file(tmp_path: Path, data: bytes, named: str | None = None) -> tuple[str, str]:
    """The reason the contract gives for the file ``data`` given for the record that counts at the plan stage under the
    digest ``named``, which is the digest of ``data`` unless another is given."""
    digest = named or _digest_of(data)
    found = _find(_holding(tmp_path, {f"{hex_of(digest)}/car.json": data}), counting=[digest])
    (problem,) = found.found.problems
    assert found.found.records == ()
    assert found.found.digests_of_wrong_files == (digest,)
    return problem.reason, problem.problem


def test_a_file_that_is_not_a_record_is_a_wrong_file(tmp_path: Path) -> None:
    reason, _ = _wrong_file(tmp_path, b"not a record")
    assert reason == OTHER_RECORD_NOT_A_RECORD


def test_a_record_that_fails_its_own_integrity_check_is_a_wrong_file(tmp_path: Path) -> None:
    broken = another_directory()
    broken["verdict"]["value"] = "not_met"
    reason, _ = _wrong_file(tmp_path, record_bytes(broken))
    assert reason == OTHER_RECORD_FAILS_ITS_INTEGRITY_CHECKS


def test_a_file_whose_record_has_another_digest_is_a_wrong_file(tmp_path: Path) -> None:
    reason, sentence = _wrong_file(tmp_path, record_bytes(another_directory()), "sha256:" + "d" * 64)
    assert reason == OTHER_RECORD_IS_ANOTHER_RECORD
    assert "sha256:" + "d" * 64 in sentence


def test_a_file_larger_than_the_contract_reads_is_a_wrong_file(
    tmp_path: Path,
) -> None:
    data = b" " * (MAX_OTHER_RECORD_BYTES + 100)
    reason, _ = _wrong_file(tmp_path, data)
    assert reason == OTHER_RECORD_TOO_LARGE


def test_the_limit_leaves_unread_only_records_that_do_not_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    replaced, counting = another_directory(), another_directory()
    counting["subject"]["project_directory"] = "counts"
    monkeypatch.setattr(_CONTRACT, "MAX_UNIT_RECORDS", 1)
    own = record_digest(sample_document())
    found = _find(
        _held(tmp_path, replaced, counting),
        counting=[record_digest(counting), own, own],
        accepted=[record_digest(replaced)],
    )
    assert [car.subject.project_directory for car in found.found.records] == ["counts"]
    assert found.found.over_the_limit == (record_digest(replaced),)


def test_a_record_that_counts_can_never_be_left_unread_by_the_limit() -> None:
    """The limit is one more than the stages of a unit, so the counting records, one for each stage, always fit."""
    assert 1 + MAX_UNIT_RECORDS > len(RUN_STAGES)


def _unit(
    *, integrity_holds: bool = True, complete: bool = True, compare_error: str | None = None, differs: bool = False
) -> UnitRead:
    loaded = Record(_own(), {}, b"", Path("."), Path("car.json"), None, None)
    held = (CitedFileNotHeld("units/root/file.json", "sha256:" + "1" * 64, 1),)
    cited = CitedFiles((), () if complete else held, {})
    found = [SimpleNamespace(reason="another_run", problem="a difference")] if differs else []
    read = SimpleNamespace(comparison=SimpleNamespace(differences=found))
    return UnitRead("root", "sha256:" + "0" * 64, loaded, cited, cast(Any, read), compare_error, integrity_holds)


def _compared(tmp_path: Path, unit: UnitRead, *, relied_on: bool = True, with_statement: bool = True) -> Any:
    other = another_directory()
    verified = _verified(statement_listing(counting=[record_digest(other)]))
    checking = cast(Checking, SimpleNamespace(given=_held(tmp_path, other), other_record_files={}))
    return _other_records(checking, _packaged(), unit, verified if with_statement else None, relied_on)


def test_a_record_that_holds_in_a_run_that_holds_is_compared_with_the_other_records(tmp_path: Path) -> None:
    assert len(_compared(tmp_path, _unit()).found.records) == 1


def test_no_other_record_is_compared_in_a_run_that_does_not_hold(tmp_path: Path) -> None:
    assert _compared(tmp_path, _unit(), relied_on=False) is None


def test_no_other_record_is_compared_without_a_run_statement(tmp_path: Path) -> None:
    assert _compared(tmp_path, _unit(), with_statement=False) is None


def test_no_other_record_is_compared_with_a_record_that_fails_its_own_integrity_check(tmp_path: Path) -> None:
    assert _compared(tmp_path, _unit(integrity_holds=False)) is None


def test_no_other_record_is_compared_with_a_record_whose_cited_files_are_not_all_held(tmp_path: Path) -> None:
    assert _compared(tmp_path, _unit(complete=False)) is None


def test_no_other_record_is_compared_when_the_comparison_with_the_run_statement_failed(tmp_path: Path) -> None:
    assert _compared(tmp_path, _unit(compare_error="it could not be compared")) is None


def test_no_other_record_is_compared_with_a_record_that_differs_from_its_run_statement(tmp_path: Path) -> None:
    assert _compared(tmp_path, _unit(differs=True)) is None


def _finding(*, not_given: int = 0, wrong: int = 0, not_read: int = 0) -> UnitRecordsFinding:
    def refs(first: int, count: int) -> list[dict[str, str]]:
        return [{"stage": "plan", "digest": f"sha256:{first + n:064x}"} for n in range(count)]

    mine = ComparedRecord.model_validate(
        {
            "digest": "sha256:" + "f" * 64,
            "under_verification": True,
            "listed_by_the_run_statement": True,
            "counts_at_a_stage": True,
        }
    )
    return UnitRecordsFinding.model_validate(
        {
            "compared": [mine],
            "disagreements": [],
            "accepted_records_not_given": refs(1, not_given),
            "accepted_records_with_a_wrong_file": refs(100, wrong),
            "accepted_records_not_read": refs(200, not_read),
        }
    )


def test_an_accepted_record_that_is_not_given_makes_the_unit_exit_6() -> None:
    assert exit_code_of(_finding(not_given=1)) is ExitCode.COVERAGE_GAP


def test_an_accepted_record_left_unread_by_the_limit_makes_the_unit_exit_6() -> None:
    assert exit_code_of(_finding(not_read=1)) is ExitCode.COVERAGE_GAP


def test_a_file_given_for_an_accepted_record_that_is_not_that_record_makes_the_unit_exit_9() -> None:
    assert exit_code_of(_finding(wrong=1)) is ExitCode.INTEGRITY_FAILED


def test_a_wrong_file_beside_a_missing_record_makes_the_unit_exit_9_by_precedence() -> None:
    assert exit_code_of(_finding(not_given=1, wrong=1, not_read=1)) is ExitCode.INTEGRITY_FAILED


def test_a_unit_with_every_accepted_record_compared_exits_0() -> None:
    assert exit_code_of(_finding()) is ExitCode.OK


def test_a_report_without_a_comparison_changes_no_exit_code() -> None:
    assert exit_code_of(None) is ExitCode.OK


def _result(state: str, finding: UnitRecordsFinding | None) -> UnitResult:
    verification = SimpleNamespace(unit_records=finding)
    report = cast(Any, SimpleNamespace(verification=verification))
    found = cast(Any, SimpleNamespace())
    return UnitResult("u", cast(Any, state), cast(Any, None), report=report, other_records=found)


def test_the_exit_code_of_a_unit_folds_its_own_state_and_its_other_records_by_precedence() -> None:
    missing, wrong = _finding(not_given=1), _finding(wrong=1)
    assert _result("verified", missing).exit_code is ExitCode.COVERAGE_GAP
    assert _result("verified", wrong).exit_code is ExitCode.INTEGRITY_FAILED
    assert _result("verified", _finding()).exit_code is ExitCode.OK
    assert _result("cited_files_not_held", missing).exit_code is ExitCode.COVERAGE_GAP
    assert _result("cited_files_not_held", wrong).exit_code is ExitCode.INTEGRITY_FAILED
    assert _result("does_not_verify", missing).exit_code is ExitCode.INTEGRITY_FAILED


def test_a_unit_whose_comparison_was_not_made_exits_by_its_own_state() -> None:
    assert UnitResult("u", "verified", cast(Any, None)).exit_code is ExitCode.OK


def test_a_unit_whose_comparison_with_its_run_statement_failed_is_never_shown_as_verified(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(unit_checks, "_notes_of", lambda context, report: NO_NOTES)
    monkeypatch.setattr(unit_checks, "_reading", lambda context, report: cast(Any, None))
    monkeypatch.setattr(unit_checks, "_hidden_report", lambda report, folder: report)
    monkeypatch.setattr(unit_checks, "hidden_in", lambda document, folder: document)
    verification = SimpleNamespace(model_dump=lambda **options: {})
    report = cast(Any, SimpleNamespace(exit_code=ExitCode.OK, verification=verification))
    held = SimpleNamespace(not_held=(), sources={})

    def result(compare_error: str | None) -> UnitResult:
        context = SimpleNamespace(
            folder="root",
            relied_on=True,
            integrity_holds=True,
            cited=held,
            compare_error=compare_error,
            scratch=Path("."),
            other_records=None,
        )
        return unit_checks._verified_unit(cast(Any, context), report, None, None, (), ())

    assert result(None).state == "verified"
    failed = result("it could not be compared")
    assert failed.state == "does_not_verify"
    assert failed.exit_code is ExitCode.INTEGRITY_FAILED
    assert "it could not be compared" in failed.problems


def test_a_unit_whose_comparison_failed_is_given_to_the_population_as_a_check_that_did_not_finish() -> None:
    cited = SimpleNamespace(not_held=(), problems=())

    def reading(compare_error: str | None) -> Any:
        context = SimpleNamespace(
            folder="root",
            listed="sha256:" + "0" * 64,
            relied_on=True,
            cited=cited,
            compare_error=compare_error,
            record=SimpleNamespace(car=_own()),
        )
        return unit_checks._reading(cast(Any, context), cast(Any, SimpleNamespace(verification=object())))

    assert reading(None).report is not None
    failed = reading("it could not be compared")
    assert failed.report is None
    assert failed.not_checked_because == "check_did_not_finish"


def test_an_upload_that_the_statement_accepts_at_another_stage_is_not_counted_as_conflicting() -> None:
    own = record_digest(sample_document())
    accepted, upload = "sha256:" + "a" * 64, "sha256:" + "b" * 64
    listing = statement_listing(counting=[own] * 3, accepted=[accepted])
    document = listing.model_dump(mode="json", by_alias=True)
    document["predicate"]["units"][0]["stages"][1]["conflicting_uploads"] = sorted([accepted, upload])
    found = other_records_of(_own(), _packaged(), _verified(RunStatement.model_validate(document)), {}, None)
    assert found.conflicting_uploads == 1
