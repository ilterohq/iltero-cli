"""The report section about failed results that no unit's result counts, and the facts about the reading."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any, get_args

import pytest
from iltero_schemas.models.iac.identity_resolution import UnresolvedReasonAtRuntime
from iltero_schemas.models.iac.unresolved_resources import UnresolvedResources
from iltero_schemas.vectors.vector_reports import vector_reader_signing_keys_file
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys

from iltero.assurance.car.loaded_record import Record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.report.collect import build_report
from iltero.assurance.car.report.model import Paragraph, Section, Table
from iltero.assurance.car.verified import VerifyReport, verify_record
from iltero.assurance.iac.runtime.unmatched import (
    COULD_NOT_BE_COUNTED,
    NOT_PART_OF_THE_RESULT,
    QUESTION,
    REASON_WORDS,
    SEE_NAMES,
    unmatched_section,
)
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.unit.assurance.car.collected_events import record_resolutions
from tests.unit.assurance.car.runtime_vector_helpers import LOCAL, TRACKED, record_of
from tests.unit.assurance.iac.runtime.unmatched_helpers import (
    ACCOUNT,
    IN_THE_UNIT,
    OTHER_ACCOUNT,
    UNMATCHED,
    _arn,
    _change,
    _damage,
    _fail_unmatched,
    _observed,
    _result,
    _serve,
)


def _texts(section: Section) -> str:
    return "\n".join(block.text for block in section.blocks if isinstance(block, Paragraph))


def _tables(section: Section) -> list[Table]:
    return [block for block in section.blocks if isinstance(block, Table)]


def _every_text(section: Section) -> str:
    cells = [cell for table in _tables(section) for row in table.rows for cell in row]
    return _texts(section) + "\n" + "\n".join(cells)


@pytest.fixture
def served(tmp_path: Path) -> Record:
    return record_of(TRACKED, tmp_path)


def test_every_reason_a_resource_matches_no_unit_has_its_words() -> None:
    assert set(REASON_WORDS) == set(get_args(UnresolvedReasonAtRuntime))


def test_a_run_the_server_opened_without_failures_says_none_are_kept(served: Record) -> None:
    section = unmatched_section(served, _change(served), record_resolutions(served), list_names=True)
    text = _texts(section)
    assert NOT_PART_OF_THE_RESULT not in text and "undecided" not in text
    assert "The CLI cannot tell whether the scan was filtered or incomplete." in text
    assert "No failed result of a mapped check is on a resource matched to no unit." in text
    assert "No failed result about an account or a region as a whole is kept." in text
    assert "not listed, so this section does not show that the scan was complete" in text
    assert _tables(section) == []


def test_a_failed_result_on_a_resource_matched_to_no_unit_is_a_row_in_the_report_written_to_a_file(
    served: Record, monkeypatch: pytest.MonkeyPatch
) -> None:
    _serve(monkeypatch, _observed(served, _fail_unmatched))
    section = unmatched_section(served, _change(served), record_resolutions(served), list_names=True)
    (table,) = _tables(section)
    assert table.header == ("Check", "Resource", "Why it matched no unit")
    assert table.rows == (
        ("rds_instance_storage_encrypted", UNMATCHED, REASON_WORDS["possibly_managed_identity_unknown"]),
    )
    assert table.literal == (True, True, False)
    assert "1 failed result of mapped checks is on resources matched to no unit." in _texts(section)
    assert SEE_NAMES not in _texts(section)


def test_the_printed_report_counts_and_names_nothing(served: Record, monkeypatch: pytest.MonkeyPatch) -> None:
    def edit(document: dict[str, Any]) -> None:
        _fail_unmatched(document)
        document["results_about_an_account_or_region"] = 1
        document["failures_about_an_account_or_region"] = [
            {"rule_id": "account_check", "account": OTHER_ACCOUNT, "region": "eu-west-1"}
        ]

    _serve(monkeypatch, _observed(served, edit))
    section = unmatched_section(served, _change(served), record_resolutions(served), list_names=False)
    shown = _every_text(section)
    assert _tables(section) == []
    assert "1 failed result of mapped checks is on resources matched to no unit." in shown
    assert "1 failed result is about an account or a region as a whole." in shown
    assert "can leave the result of a resource undecided" in shown
    assert shown.strip().endswith(SEE_NAMES)
    for name in (UNMATCHED, "runtime-check-vector", OTHER_ACCOUNT, ACCOUNT, "eu-west-1", "account_check"):
        assert name not in shown


def test_a_failure_about_an_account_is_a_row_with_its_account_and_region(
    served: Record, monkeypatch: pytest.MonkeyPatch
) -> None:
    def edit(document: dict[str, Any]) -> None:
        document["results_about_an_account_or_region"] = 2
        document["failures_about_an_account_or_region"] = [
            {"rule_id": "account_check", "account": OTHER_ACCOUNT, "region": None},
            {"rule_id": "account_check", "account": OTHER_ACCOUNT, "region": "eu-west-1"},
        ]

    _serve(monkeypatch, _observed(served, edit))
    (table,) = _tables(unmatched_section(served, _change(served), record_resolutions(served), list_names=True))
    assert table.header == ("Check", "Account", "Region")
    assert table.rows == (
        ("account_check", OTHER_ACCOUNT, "Every region"),
        ("account_check", OTHER_ACCOUNT, "eu-west-1"),
    )


def test_a_failed_result_the_record_lists_nowhere_is_counted_not_dropped(
    served: Record, monkeypatch: pytest.MonkeyPatch
) -> None:
    def edit(document: dict[str, Any]) -> None:
        document["results"].append(_result("rds_instance_storage_encrypted", _arn("somewhere-else"), "fail"))
        document["results"].sort(key=lambda each: each["scanner_address"])

    _serve(monkeypatch, _observed(served, edit))
    text = _texts(unmatched_section(served, _change(served), record_resolutions(served), list_names=False))
    assert "No failed result of a mapped check is on a resource matched to no unit." in text
    assert "1 failed result is on resources that the record lists neither as belonging to this unit" in text
    assert "somewhere-else" not in text


def test_a_failed_result_on_a_resource_of_the_unit_is_not_listed_here(served: Record) -> None:
    # The sample's failed result is on a resource that resolves to the unit.
    section = unmatched_section(served, _change(served), record_resolutions(served), list_names=True)
    assert "No failed result of a mapped check is on a resource matched to no unit." in _texts(section)
    assert "neither" not in _texts(section)


def test_a_long_table_is_cut_and_says_how_many_rows_are_not_shown(
    served: Record, monkeypatch: pytest.MonkeyPatch
) -> None:
    unmatched = {f"{UNMATCHED}{number:03d}": "not_in_any_applied_identities_served" for number in range(52)}

    def edit(document: dict[str, Any]) -> None:
        document["results"] = sorted(
            (_result("rds_instance_storage_encrypted", arn, "fail") for arn in unmatched),
            key=lambda each: each["scanner_address"],
        )

    document = UnresolvedResources.model_validate(
        {
            "apiVersion": "iltero.com/v1",
            "kind": "UnresolvedResources",
            "run": served.car.run.id,
            "read_at": "2026-12-04T21:06:49Z",
            "reading_digest": "sha256:" + "ab" * 32,
            "resources": [
                {
                    "identity": {"provider": "aws", "scheme": "aws_arn", "value": arn},
                    "resolution": {"outcome": "unresolved", "reason": reason},
                }
                for arn, reason in sorted(unmatched.items())
            ],
        }
    )
    _serve(monkeypatch, _observed(served, edit), unresolved=document)
    section = unmatched_section(served, _change(served), record_resolutions(served), list_names=True)
    (table,) = _tables(section)
    assert len(table.rows) == 50
    assert "2 more rows are not shown." in _texts(section)


def test_a_local_run_shows_the_number_of_failed_results_and_no_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    local = record_of(LOCAL, tmp_path)
    for names in (True, False):
        section = unmatched_section(local, _change(local), record_resolutions(local), list_names=names)
        text = _texts(section)
        assert _tables(section) == []
        assert "This is a local check. It matches no resource to a unit, so it lists no rows." in text
        assert "holds 1 failed result of mapped checks on a resource, and 0 failed results about an account" in text
        assert "The failed results on a resource are not part of this unit's result." in text
        assert "Some of them may be on this unit's resources." in text
        assert "undecided" not in text
        assert SEE_NAMES not in text
        assert UNMATCHED not in _every_text(section) and IN_THE_UNIT not in _every_text(section)


def test_a_result_with_a_hidden_value_is_said_to_be_left_out_of_the_count(
    served: Record, monkeypatch: pytest.MonkeyPatch
) -> None:
    def edit(document: dict[str, Any]) -> None:
        document["redacted_results"] = 2
        document["malformed_results"] = 1

    _serve(monkeypatch, _observed(served, edit))
    text = _texts(unmatched_section(served, _change(served), record_resolutions(served), list_names=False))
    assert "3 results of the report had a value that redaction hid or that could not be read." in text


@pytest.mark.parametrize("how", ["missing", "garbage", "wrong digest"])
def test_an_observations_file_that_cannot_be_used_says_could_not_be_counted_never_none(
    served: Record, how: str
) -> None:
    scanners = served.car.stages["runtime"].scanners
    assert scanners is not None
    _damage(served, scanners.reports[0].observations, how)
    text = _texts(unmatched_section(served, _change(served), record_resolutions(served), list_names=True))
    assert f"Failed results {COULD_NOT_BE_COUNTED}" in text
    assert "No failed result" not in text and " 0 failed" not in text


@pytest.mark.parametrize("how", ["missing", "garbage", "wrong digest"])
def test_an_unresolved_resources_file_that_cannot_be_used_says_could_not_be_counted(served: Record, how: str) -> None:
    change = _change(served)
    ref = next(each for each in served.car.evidence_refs if each.digest == change.unresolved_resources_digest)
    _damage(served, ref.path, how)
    text = _texts(unmatched_section(served, change, record_resolutions(served), list_names=True))
    assert f"Failed results on resources matched to no unit {COULD_NOT_BE_COUNTED}" in text
    assert "No failed result of a mapped check" not in text


def test_the_section_uses_none_of_the_words_the_report_never_says(
    served: Record, monkeypatch: pytest.MonkeyPatch
) -> None:
    _serve(monkeypatch, _observed(served, _fail_unmatched))
    text = _every_text(
        unmatched_section(served, _change(served), record_resolutions(served), list_names=True)
    ) + "".join(REASON_WORDS.values())
    for word in ("untracked", "unmanaged", "compliant", "passed", "proves"):
        assert word not in text.lower().replace(UNMATCHED.lower(), "")


def test_the_not_part_of_the_result_sentence_is_only_with_failures_on_resources_matched_to_no_unit(
    served: Record, monkeypatch: pytest.MonkeyPatch
) -> None:
    def edit(document: dict[str, Any]) -> None:
        document["results_about_an_account_or_region"] = 1
        document["failures_about_an_account_or_region"] = [
            {"rule_id": "account_check", "account": OTHER_ACCOUNT, "region": None}
        ]

    _serve(monkeypatch, _observed(served, edit))
    only_account = _texts(unmatched_section(served, _change(served), record_resolutions(served), list_names=True))
    assert NOT_PART_OF_THE_RESULT not in only_account
    assert "Such a failure can leave the result of a resource undecided." in only_account
    _serve(monkeypatch, _observed(served, _fail_unmatched))
    assert NOT_PART_OF_THE_RESULT in _texts(
        unmatched_section(served, _change(served), record_resolutions(served), list_names=False)
    )


def test_the_reason_sentences_say_no_more_than_the_contract_does() -> None:
    assert REASON_WORDS["not_in_any_applied_identities_served"] == (
        "No applied identities document served for the run lists this resource as current or deleted."
    )
    assert REASON_WORDS["withheld_by_the_server"] == (
        "The server withheld this resource from every unit whose document lists it."
    )
    assert "yet" not in REASON_WORDS["deleted_by_the_latest_tracked_apply"].lower().split()
    assert "may be older than the deletion" in REASON_WORDS["deleted_by_the_latest_tracked_apply"]
    assert REASON_WORDS["possibly_managed_identity_unknown"] == (
        "A unit lists a resource without a readable cloud identifier that could be this one."
    )


def test_a_failure_listed_nowhere_is_said_to_possibly_belong_to_another_unit(
    served: Record, monkeypatch: pytest.MonkeyPatch
) -> None:
    def edit(document: dict[str, Any]) -> None:
        document["results"].append(_result("rds_instance_storage_encrypted", _arn("somewhere-else"), "fail"))
        document["results"].sort(key=lambda each: each["scanner_address"])

    _serve(monkeypatch, _observed(served, edit))
    assert "may belong to another unit" in _texts(
        unmatched_section(served, _change(served), record_resolutions(served), list_names=False)
    )


def test_a_run_whose_resolution_files_are_not_all_given_has_its_unmatched_failures_not_counted(
    served: Record,
) -> None:
    for folder in served.root.rglob("resolutions"):
        shutil.rmtree(folder)
    text = _texts(unmatched_section(served, _change(served), record_resolutions(served), list_names=False))
    assert f"Failed results on resources matched to no unit {COULD_NOT_BE_COUNTED}" in text


def _unmatched_text_of_the_report(record: Record) -> tuple[VerifyReport, str]:
    """Verify ``record`` and build its report, as ``record report`` does, and give the text of the unmatched section."""
    verified = verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    section = next(
        each for each in build_report(record, verified, list_names=False).sections if each.question == QUESTION
    )
    return verified, _texts(section)


@pytest.fixture
def _vector_trust(monkeypatch: pytest.MonkeyPatch) -> None:
    trusted = vector_reader_signing_keys_file(run_statement_vector_keys())
    trust_keys(monkeypatch, trusted.keys)


@pytest.mark.usefixtures("_vector_trust")
def test_the_verification_of_a_record_that_holds_gives_the_report_its_resolutions(served: Record) -> None:
    verified, text = _unmatched_text_of_the_report(served)
    assert verified.problems == () and verified.resolutions is not None
    assert COULD_NOT_BE_COUNTED not in text


@pytest.mark.usefixtures("_vector_trust")
def test_the_report_of_a_record_with_a_resolution_file_missing_says_failures_could_not_be_counted(
    served: Record,
) -> None:
    next(served.root.rglob("resolutions/001.json")).unlink()
    verified, text = _unmatched_text_of_the_report(served)
    assert verified.resolutions is None
    assert f"Failed results on resources matched to no unit {COULD_NOT_BE_COUNTED}" in text


@pytest.mark.usefixtures("_vector_trust")
def test_the_report_of_a_record_whose_evaluation_file_changed_says_failures_could_not_be_counted(
    served: Record,
) -> None:
    """A changed evaluation file is found by the check of the kept files, and the resolution files are all given."""
    changed = next(served.root.rglob("evaluations/001.json"))
    changed.write_bytes(changed.read_bytes().replace(b"1", b"2", 1))
    verified, text = _unmatched_text_of_the_report(served)
    assert verified.verification.properties.integrity.state == "failed"
    assert verified.resolutions is None
    assert f"Failed results on resources matched to no unit {COULD_NOT_BE_COUNTED}" in text


@pytest.mark.parametrize("name", ["tracked_run_runtime_check_empty_reading", "local_run_runtime_check_empty_reading"])
def test_an_empty_reading_says_the_record_keeps_no_report_and_not_that_nothing_failed(
    name: str, tmp_path: Path
) -> None:
    record = record_of(f"iac/{name}", tmp_path)
    text = _texts(unmatched_section(record, _change(record), record_resolutions(record), list_names=True))
    assert "the record keeps no report. Nothing shows what the scanner found." in text
    assert "holds no failed result" not in text and "No failed result" not in text


def test_a_long_table_of_account_failures_is_cut_and_says_how_many_rows_are_not_shown(
    served: Record, monkeypatch: pytest.MonkeyPatch
) -> None:
    def edit(document: dict[str, Any]) -> None:
        document["results_about_an_account_or_region"] = 52
        document["failures_about_an_account_or_region"] = [
            {"rule_id": f"account_check_{number:03d}", "account": OTHER_ACCOUNT, "region": None} for number in range(52)
        ]

    _serve(monkeypatch, _observed(served, edit))
    section = unmatched_section(served, _change(served), record_resolutions(served), list_names=True)
    (table,) = _tables(section)
    assert len(table.rows) == 50
    assert "2 more rows are not shown." in _texts(section)
    printed = unmatched_section(served, _change(served), record_resolutions(served), list_names=False)
    assert "52 failed results are about an account or a region as a whole." in _texts(printed)
    assert _tables(printed) == [] and "to see names." in _texts(printed)


@pytest.mark.parametrize("how", ["missing", "garbage", "wrong digest"])
def test_failures_about_an_account_are_still_counted_when_the_unresolved_file_cannot_be_used(
    served: Record, how: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def edit(document: dict[str, Any]) -> None:
        document["results_about_an_account_or_region"] = 1
        document["failures_about_an_account_or_region"] = [
            {"rule_id": "account_check", "account": OTHER_ACCOUNT, "region": None}
        ]

    change = _change(served)
    ref = next(each for each in served.car.evidence_refs if each.digest == change.unresolved_resources_digest)
    _damage(served, ref.path, how)
    _serve(monkeypatch, _observed(served, edit))
    section = unmatched_section(served, change, record_resolutions(served), list_names=True)
    assert f"Failed results on resources matched to no unit {COULD_NOT_BE_COUNTED}" in _texts(section)
    assert "1 failed result is about an account or a region as a whole." in _texts(section)
    assert _tables(section)[0].rows == (("account_check", OTHER_ACCOUNT, "Every region"),)


@pytest.mark.parametrize("field", ["redacted_results", "malformed_results"])
def test_a_hidden_account_or_resource_name_is_counted_and_never_shown(
    field: str, served: Record, monkeypatch: pytest.MonkeyPatch
) -> None:
    def edit(document: dict[str, Any]) -> None:
        document[field] = 2
        document["results"] = [each for each in document["results"] if each["scanner_address"] != UNMATCHED]

    _serve(monkeypatch, _observed(served, edit))
    section = unmatched_section(served, _change(served), record_resolutions(served), list_names=True)
    text = _every_text(section)
    assert "2 results of the report had a value that redaction hid or that could not be read." in text
    assert "A failed result among them is not counted here." in text
    assert UNMATCHED not in text and ACCOUNT not in text
