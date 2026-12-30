"""The words of a record whose runtime check files are not given, and who decides that the record is not decided."""

from __future__ import annotations

import base64
import json
import shutil
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.verification import VerificationReport
from iltero_schemas.statement import PackagedRecordError
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_reports import REPORT_VECTORS, vector_reader_signing_keys_file
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys
from iltero_schemas.verifier import VerificationReportWithProblems

from iltero import cli
from iltero.assurance.car import verified as verified_module
from iltero.assurance.car.completeness import verdict
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.not_given import NOT_GIVEN_WORDS, files_not_given_words
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.render import VERIFY_NOT_DECIDED, VERIFY_STATEMENT_FAILED, _answer
from iltero.assurance.car.report.collect import (
    NOT_DECIDED,
    NOT_DECIDED_UNCERTAIN,
    NOT_GIVEN_BY_THE_CONTRACT,
    NOT_GIVEN_ITEM,
    build_report,
)
from iltero.assurance.car.report.model import Items
from iltero.assurance.car.verified import VerifyReport, verify_record
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.unit.assurance.car.conftest import sample_record_folder

TRACKED = "iac/tracked_run_runtime_check"
LOCAL = "iac/local_run_runtime_check"
PASSING = "iac/tracked_run_runtime_check_empty_reading_no_selected_type"
REPORTS = Path(str(VECTORS)) / "reports"
FIRST = "Verification could not be decided: 1 file of a runtime check is not given. "
FIRST += "No problem was found in the files given. The checks that require every file were not made. "
FIRST += "Nothing the record says is established."


@pytest.fixture(autouse=True)
def _vector_trust(monkeypatch: pytest.MonkeyPatch) -> None:
    trusted = vector_reader_signing_keys_file(run_statement_vector_keys())
    trust_keys(monkeypatch, trusted.keys)


def _record(tmp_path: Path, name: str, *, without_files: bool = True) -> Record:
    unit = sample_record_folder(f"{name}.json", tmp_path).parent
    if without_files:
        for folder in unit.rglob("evaluations"):
            shutil.rmtree(folder)
    return load_record(unit / "car.json")


def _statement(name: str) -> bytes:
    return (Path(str(VECTORS)) / "run_statements" / f"{name}.json").read_bytes()


def _contract_report(name: str) -> VerificationReport:
    return VerificationReport.model_validate(json.loads((REPORTS / "iac" / name).read_text(encoding="utf-8")))


def test_the_contract_s_answer_decides_when_the_cli_s_own_list_of_files_not_given_is_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The contract says the files are not given. The CLI's own check found none, and the answer is still exit 9."""
    record = _record(tmp_path, TRACKED, without_files=False)
    contract = _contract_report("verification_report_local_run_runtime_check_without_its_evaluation_files.json")
    monkeypatch.setattr(
        verified_module,
        "verification_report",
        lambda *args, **options: VerificationReportWithProblems(contract, (), None),
    )
    report = verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert report.problems == () and report.files_not_given == ()
    assert report.not_decided
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    claims = {claim.key: claim.value for claim in report.claims}
    assert claims["record_integrity"].startswith("NOT DECIDED — files of a runtime check are not given.")
    assert _answer(report).startswith("Verification could not be decided: files of a runtime check are not given.")


def test_the_report_of_a_contract_only_decision_names_the_first_file_the_contract_gives(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = _record(tmp_path, TRACKED, without_files=False)
    contract = _contract_report("verification_report_local_run_runtime_check_without_its_evaluation_files.json")
    monkeypatch.setattr(
        verified_module,
        "verification_report",
        lambda *args, **options: VerificationReportWithProblems(contract, (), None),
    )
    report = build_report(
        record,
        verify_record(record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE),
        list_names=False,
    )
    section = next(each for each in report.sections if each.question == "What remains uncertain?")
    items = section.blocks[0]
    assert isinstance(items, Items)
    detail = contract.properties.integrity.detail
    words = NOT_GIVEN_WORDS["runtime_files_not_given"]
    assert items.items[:2] == (
        NOT_DECIDED_UNCERTAIN.format(rest=words.rest),
        NOT_GIVEN_BY_THE_CONTRACT.format(cause=words.cause(0, starts_sentence=True), first=detail),
    )
    assert items.under == ()


def test_a_record_that_passes_is_not_called_a_pass_when_its_files_are_not_given(tmp_path: Path) -> None:
    record = _record(tmp_path, PASSING)
    report = verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    recorded = verdict(record.car)
    assert recorded.startswith("CHECKS MET")
    line = next(claim.value for claim in report.claims if claim.key == "verdict")
    assert line == (
        f"NOT CHECKED — the record says: {recorded}. Files of a runtime check are not given, so this is not verified."
    )
    assert not line.startswith(("CHECKS MET", "PASS", "HOLDS"))


def test_the_words_of_a_record_without_its_evaluation_files_are_these(tmp_path: Path) -> None:
    record = _record(tmp_path, LOCAL)
    report = verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert _answer(report) == FIRST
    claims = {claim.key: claim.value for claim in report.claims}
    assert claims["record_integrity"] == (
        "NOT DECIDED — 1 file of a runtime check is not given. No problem was found in the files given. "
        "The checks that require every file were not made."
    )
    built = build_report(record, report, list_names=False)
    assert built.failed_because == (
        "This record could not be verified: 1 file of a runtime check is not given. "
        "No problem was found in the files given. "
        "The checks that require every file were not made. Nothing in this report is established. "
        "It shows what the record says.",
    )
    assert built.notice[0] == built.failed_because[0]
    section = next(each for each in built.sections if each.question == "What remains uncertain?")
    items = section.blocks[0]
    assert isinstance(items, Items)
    assert items.items[0] == (
        "Verification could not be decided. No problem was found in the "
        "files given. The checks that require every file "
        "were not made. Nothing in this report is established."
    )
    assert items.items[1] == "1 file of a runtime check is not given:"
    assert items.under[1] == tuple(str(problem) for problem in report.files_not_given) != ()
    assert items.under[0] == ()


def test_the_line_of_a_file_that_is_not_given_has_no_colon_after_its_path(tmp_path: Path) -> None:
    record = _record(tmp_path, LOCAL)
    report = verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    ref = next(ref for ref in record.car.evidence_refs if "/evaluations/" in ref.path)
    assert [str(problem) for problem in report.files_not_given] == [
        f"{ref.path} is not given. The record names it by {ref.digest}"
    ]


def test_the_report_exits_nine_for_files_not_given_with_no_option_asked_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    unit = _record(tmp_path, LOCAL).source
    monkeypatch.setattr(sys, "argv", ["iltero", "record", "report", str(unit)])
    assert cli._run() == ExitCode.INTEGRITY_FAILED
    assert NOT_DECIDED.split("{")[0] in capsys.readouterr().out


def _with_trust_reason(report: VerifyReport, reason: str) -> VerifyReport:
    """The report as if the run statement had said ``reason`` of the record, the files still not given."""
    verification = report.verification
    level = verification.trust_level.model_copy(update={"level": "self_attested", "reason": reason})
    return replace(report, verification=verification.model_copy(update={"trust_level": level}))


def test_a_statement_that_does_not_hold_is_said_first_when_files_are_not_given(tmp_path: Path) -> None:
    """The contract's record and statement for the report of a statement that does not hold."""
    source = REPORT_VECTORS[
        ""
        "iac/verification_report_runtime_check_without_its_evaluation_files_with_a_run_statement_that_does_not_hold.json"
    ]
    record = _record(tmp_path, source["record"]["vector"].removesuffix(".json"))
    report = verify_record(
        record,
        signing_keys_source(),
        _statement(source["run_statement"]["vector"].removesuffix(".json")),
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    assert report.statement_refusal is not None and "does not match this record" in report.statement_refusal
    assert _answer(report).startswith(report.statement_refusal)
    built = build_report(record, report, list_names=False)
    assert built.notice[0] == built.failed_because[0] == report.statement_refusal
    assert report.exit_code is ExitCode.INTEGRITY_FAILED


def test_a_refusal_by_the_server_is_said_first_when_files_are_not_given(tmp_path: Path) -> None:
    reason = "refused_by_server"
    record = _record(tmp_path, TRACKED)
    report = _with_trust_reason(
        verify_record(
            record,
            signing_keys_source(),
            _statement(TRACKED),
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ),
        reason,
    )
    refusal = report.statement_refusal
    assert refusal is not None and "does not hold" not in refusal
    assert _answer(report).startswith(refusal)
    built = build_report(record, report, list_names=False)
    assert built.notice[0] == built.failed_because[0] == refusal


@pytest.mark.parametrize("reason", ["refused_by_server", "not_checked_by_the_server"])
def test_a_refusal_by_the_server_of_a_record_that_holds_does_not_say_it_does_not_hold(
    tmp_path: Path, reason: str
) -> None:
    record = _record(tmp_path, TRACKED, without_files=False)
    report = _with_trust_reason(
        verify_record(
            record,
            signing_keys_source(),
            _statement(TRACKED),
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ),
        reason,
    )
    refusal = report.statement_refusal
    assert refusal is not None and "does not hold" not in refusal
    assert _answer(report) == refusal != VERIFY_STATEMENT_FAILED
    built = build_report(record, report, list_names=False)
    assert built.failed_because == (refusal,)


def test_the_text_for_a_count_that_is_not_known_starts_with_a_capital_where_it_starts_a_sentence() -> None:
    assert files_not_given_words(0) == "files of a runtime check are"
    assert files_not_given_words(0, starts_sentence=True) == "Files of a runtime check are"
    assert files_not_given_words(2, starts_sentence=True) == "2 files of a runtime check are"
    assert NOT_GIVEN_ITEM.format(files="Files of a runtime check are") == "Files of a runtime check are not given:"
    assert VERIFY_NOT_DECIDED.format(cause="files of a runtime check are not given", rest="").startswith(
        "Verification could not be decided: files of"
    )


def _listed_as_not_checked(name: str) -> bytes:
    """The statement of the record ``name``, changed to list its runtime record as received and not checked."""
    envelope = json.loads(_statement(name))
    payload = json.loads(base64.b64decode(envelope["payload"]))
    unit = next(each for each in payload["predicate"]["units"] if each["unit"] == "database")
    stage = next(each for each in unit["stages"] if each["stage"] == "runtime")
    record = stage["accepted_records"].pop()
    # A statement names the digest of the unresolved resources only when the server accepted a record of the run.
    payload["predicate"]["unresolved_resources_digest"] = None
    payload["subject"] = []
    payload["predicate"]["gaps"]["stages_never_accepted"].insert(0, {"stage": "runtime", "unit": "database"})
    payload["predicate"]["gaps"]["records_not_checked"].append(
        {"digest": record["digest"], "reason": "check_did_not_finish", "stage": "runtime", "unit": "database"}
    )
    envelope["payload"] = base64.b64encode(canonical_bytes(payload)).decode()
    return json.dumps(envelope).encode()


def test_a_record_the_server_did_not_check_and_whose_files_are_not_given_exits_nine_with_the_statement_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(verified_module, "es256_signature_verifies", lambda *_: True)
    record = _record(tmp_path, TRACKED)
    report = verify_record(
        record,
        signing_keys_source(),
        _listed_as_not_checked(TRACKED),
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    assert report.statement_refusal is not None
    assert _answer(report).startswith(report.statement_refusal)


def test_the_problems_the_contract_returns_with_its_report_are_the_problems_of_verify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The kept-file checks run once, inside the contract's call, and what it returns is not asked for again."""
    record = _record(tmp_path, TRACKED, without_files=False)
    contract = _contract_report("verification_report_local_run_runtime_check_without_its_evaluation_files.json")
    seen: list[bool] = []

    def given(*args: object, **options: object) -> VerificationReportWithProblems:
        seen.append(bool(options["reader_checks_hold"]))
        return VerificationReportWithProblems(contract, (("change.evaluations", "does not hold"),), None)

    monkeypatch.setattr(verified_module, "verification_report", given)
    report = verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert seen == [True]
    assert [(each.where, each.message) for each in report.problems] == [("change.evaluations", "does not hold")]
    assert report.files_not_given == ()


def test_the_retry_without_a_statement_keeps_the_signing_keys_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The retry gives the contract the signing keys file, as the first call does, so a bundle signed by a key the
    file lists is not reported as signed by an unlisted key. What the contract returns are the problems of the
    record."""
    record = _record(tmp_path, TRACKED, without_files=False)
    assert record.car.run.opened_by == "server"
    contract = _contract_report("verification_report_local_run_runtime_check_without_its_evaluation_files.json")
    kept = (("change.evaluations", "does not hold"),)
    asked: list[dict[str, object]] = []

    def given(*args: object, **options: object) -> VerificationReportWithProblems:
        asked.append(options)
        if options["statement"] is not None or options["unpackaged_paths"] is not None:
            raise PackagedRecordError("the paths do not rebuild the record")
        return VerificationReportWithProblems(contract, kept, None)

    source = signing_keys_source()

    monkeypatch.setattr(verified_module, "verification_report", given)
    report = verify_record(record, source, b"{}", cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE)
    assert [(each.where, each.message) for each in report.problems] == list(kept)
    retry = asked[-1]
    assert retry["signing_keys_file"] is source.file() and retry["statement"] is None
    assert retry["reader_checks_hold"] is False
