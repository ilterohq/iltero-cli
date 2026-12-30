"""What ``record verify`` and the report say about a runtime check's drift check: the contract's result for it, and
what the pipeline claimed two readings found.

Every record here is one of the contract's sample records, read with the run statement the server signed for it.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any, get_args

import pytest
from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.common.size_limits import MAX_RESOURCES
from iltero_schemas.models.common.verification import PropertyResult, VerificationReport
from iltero_schemas.models.common.verification_results import CHECK_AFTER_DEPLOYMENT_RESULTS
from iltero_schemas.models.common.verification_states import VerificationState
from iltero_schemas.models.iac.drift_check import DriftedResource
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_reports import vector_reader_signing_keys_file
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys

from iltero.assurance.car.loaded_record import Record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.report.collect import build_report
from iltero.assurance.car.report.display import property_result_sentence
from iltero.assurance.car.report.model import Facts, Items, Paragraph
from iltero.assurance.car.verified import VerifyReport, verify_record
from iltero.assurance.iac.car.drift import drift_readings
from iltero.assurance.iac.runtime.drift import (
    DRIFT_RESULT_LABELS,
    NOT_SEEN,
    NOT_SUPPLIED_ROW,
    NOT_THE_APPLIED_STATE,
    NOT_TIED_TO_A_CHANGE,
    STATE_LABELS,
    drift_line,
    drift_summary,
    drifted_addresses,
)
from iltero.assurance.iac.runtime.reading import EMPTY_READING_SENTENCE
from iltero.core.console import sanitize_console_text
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.unit.assurance.car.runtime_vector_helpers import TRACKED, record_of

WITH_A_DRIFT_CHECK = "iac/tracked_run_runtime_check_with_a_drift_check"
STATE_MOVED = "iac/tracked_run_runtime_check_drift_state_moved"
DELETED = "iac/tracked_run_runtime_check_drift_on_a_resource_deleted_outside_terraform"
_DRIFT_RECORDS = [
    WITH_A_DRIFT_CHECK,
    STATE_MOVED,
    "iac/tracked_run_runtime_check_drift_on_a_withheld_address",
    DELETED,
]
_ROW = "Drift check (as the pipeline states it)"
# Every result the contract gives a runtime check's drift check, and the label the line opens with.
_RUNTIME_RESULTS = {
    ("claimed_by_record", "drift_check_supplied_by_the_pipeline"): "REPORTED BY THE PIPELINE",
    ("not_assessed", "no_drift_check_supplied"): "NOT SUPPLIED",
    ("failed", "drift_check_does_not_match_the_applied_identities"): "DOES NOT MATCH",
    ("failed", "drift_reading_made_too_long_before_the_token"): "OUTSIDE THE RUN'S TIME",
    ("failed", "drift_reading_made_after_the_run_ended"): "OUTSIDE THE RUN'S TIME",
    ("failed", "another_applied_identities"): "NOT COMPARED",
}


def _verified(name: str, folder: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Record, VerifyReport]:
    trusted = vector_reader_signing_keys_file(run_statement_vector_keys())
    trust_keys(monkeypatch, trusted.keys)
    record = record_of(name, folder)
    statement = (VECTORS / "run_statements" / f"{name}.json").read_bytes()
    verified = verify_record(
        record, signing_keys_source(), statement, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert verified.problems == ()
    return record, verified


def _change(record: Record) -> IacRuntimeCheck:
    change = record.car.change
    assert isinstance(change, IacRuntimeCheck)
    return change


def _drift_claim(verified: VerifyReport) -> str:
    return next(claim.value for claim in verified.claims if claim.key == "drift_check")


def _with_result(verified: VerifyReport, state: str, reason: str | None) -> VerificationReport:
    result = PropertyResult.model_construct(state=state, reason=reason, detail=None)
    properties = verified.verification.properties.model_copy(update={"check_after_deployment": result})
    return verified.verification.model_copy(update={"properties": properties})


def _rows(record: Record, verified: VerifyReport) -> dict[str, str]:
    return {
        label: value
        for section in build_report(record, verified, list_names=False).sections
        for block in section.blocks
        if isinstance(block, Facts)
        for label, value in block.rows
    }


def _paragraphs(record: Record, verified: VerifyReport) -> str:
    return " ".join(
        block.text
        for section in build_report(record, verified, list_names=False).sections
        for block in section.blocks
        if isinstance(block, Paragraph)
    )


def _uncertain(record: Record, verified: VerifyReport) -> tuple[str, ...]:
    section = next(
        each
        for each in build_report(record, verified, list_names=False).sections
        if each.question == "What remains uncertain?"
    )
    (items,) = section.blocks
    assert isinstance(items, Items)
    return items.items


@pytest.mark.parametrize("name", _DRIFT_RECORDS)
def test_a_drift_check_that_agrees_with_the_applied_identities_is_the_pipeline_s_word(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record, verified = _verified(name, tmp_path, monkeypatch)
    line = _drift_claim(verified)
    assert line.startswith("REPORTED BY THE PIPELINE — The pipeline supplied a drift check")
    assert line.endswith(NOT_THE_APPLIED_STATE)
    assert _rows(record, verified)[_ROW].startswith("The pipeline says that, by the times of its IaC tool")
    assert f"{NOT_TIED_TO_A_CHANGE} {NOT_SEEN}" in _paragraphs(record, verified)


def test_a_runtime_check_without_a_drift_check_says_none_was_supplied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record, verified = _verified(TRACKED, tmp_path, monkeypatch)
    assert _drift_claim(verified).startswith("NOT SUPPLIED — The runtime check carries no drift check")
    assert _rows(record, verified)[_ROW] == NOT_SUPPLIED_ROW
    assert NOT_TIED_TO_A_CHANGE not in _paragraphs(record, verified)


def test_the_drift_check_names_the_resources_the_state_and_the_document_do_not_share(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record, verified = _verified(STATE_MOVED, tmp_path, monkeypatch)
    rows = _rows(record, verified)
    assert rows[_ROW].endswith("found no difference in the 7 resources they read.")
    assert rows["Drift check against the applied identities document"] == (
        "The readings found 1 resource that the unit's applied identities document does not list. "
        "The document lists 1 resource that the state no longer held when the readings were made."
    )
    change = _change(record)
    assert change.drift_check is not None
    assert rows["Drift check: not in the state"] == change.drift_check.addresses_not_in_the_state[0]
    assert (
        rows["Drift check: not in the applied identities document"]
        == (change.drift_check.addresses_not_in_the_applied_identities[0])
    )


def test_a_deleted_resource_is_counted_and_named_apart_from_a_changed_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record, verified = _verified(DELETED, tmp_path, monkeypatch)
    change = _change(record)
    assert change.drift_check is not None
    (deleted,) = change.drift_check.differences
    assert deleted.difference == "deleted"
    assert "The pipeline says two readings found 0 changed and 1 deleted of 7 resources." in _drift_claim(verified)
    rows = _rows(record, verified)
    assert rows["Drift check: deleted"] == deleted.address
    assert "Drift check: changed" not in rows


def test_a_difference_that_is_no_drift_is_never_left_out_without_a_word(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record, _ = _verified(WITH_A_DRIFT_CHECK, tmp_path, monkeypatch)
    check = _change(record).drift_check
    assert check is not None
    gone = DriftedResource(address="aws_iam_policy.p", difference="deleted")
    quiet = {"differences": [], "differences_count": 0, "first_reading_only_differences": []}
    none = check.model_copy(update=quiet | {"empty_tags_only_differences": []})
    tags = none.model_copy(update={"empty_tags_only_differences": ["aws_iam_policy.p"]})
    once = none.model_copy(update={"first_reading_only_differences": [gone]})
    drift_and_tags = tags.model_copy(update={"differences": [gone], "differences_count": 1})
    assert "found no difference in" in drift_summary(none) and "tags" not in drift_readings(none)
    for quiet_check in (tags, once):
        assert drift_summary(quiet_check).endswith("found no drift. The report lists other differences.")
    for quiet_check in (drift_and_tags, once.model_copy(update={"differences": [gone], "differences_count": 1})):
        said = "The pipeline says the latest reading found 0 changed and 1 deleted. The report lists more."
        assert drift_summary(quiet_check) == said
    assert "the latest reading found no resource changed or deleted among" in drift_readings(tags)
    assert "For 1 resource, the pipeline says the last difference found was only that tags" in drift_readings(tags)
    assert "The first reading alone found 0 changed and 1 deleted." in drift_readings(once)
    assert drifted_addresses(tags)[0] == ("Drift check: differed only by empty tags", ["aws_iam_policy.p"])


def test_every_result_a_runtime_drift_check_can_get_has_a_label() -> None:
    runtime = {result for result in CHECK_AFTER_DEPLOYMENT_RESULTS if result in _RUNTIME_RESULTS}
    assert runtime == set(_RUNTIME_RESULTS)
    assert dict(DRIFT_RESULT_LABELS) == _RUNTIME_RESULTS
    assert set(STATE_LABELS) == set(get_args(VerificationState))


@pytest.mark.parametrize(("result", "label"), list(_RUNTIME_RESULTS.items()))
def test_the_drift_line_opens_with_the_label_and_the_contract_s_sentence_of_its_result(
    result: tuple[VerificationState, str], label: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record, verified = _verified(WITH_A_DRIFT_CHECK, tmp_path, monkeypatch)
    change = _change(record)
    line = drift_line(change, _with_result(verified, *result))
    sentence = property_result_sentence("check_after_deployment", *result)
    assert line.startswith(f"{label} — {sentence} The pipeline says ")
    # The longest line has the most resources the contract allows, half changed and half deleted.
    assert change.drift_check is not None
    half = MAX_RESOURCES // 2
    changed_and_deleted: dict[str, Any] = {
        "differences": [DriftedResource.model_construct(address="a", difference="changed")] * half
        + [DriftedResource.model_construct(address="b", difference="deleted")] * half,
        "differences_count": 2 * half,
        "empty_tags_only_differences": [],
    }
    # Or it leaves some out, and says so.
    one_fewer = {"differences": changed_and_deleted["differences"][1:], "differences_count": 2 * half - 1}
    others = {"empty_tags_only_differences": ["c"]}
    no_drift = {"differences": [], "differences_count": 0}
    for lists in (changed_and_deleted, one_fewer | others, no_drift | others):
        most = change.drift_check.model_copy(update={"resources_read": MAX_RESOURCES} | lists)
        line = drift_line(change.model_copy(update={"drift_check": most}), _with_result(verified, *result))
        # ``record verify`` prints the line whole, even when an empty reading is said after it.
        assert sanitize_console_text(f"{line} {EMPTY_READING_SENTENCE}") == f"{line} {EMPTY_READING_SENTENCE}"


@pytest.mark.parametrize("result", sorted(CHECK_AFTER_DEPLOYMENT_RESULTS - set(_RUNTIME_RESULTS), key=str))
def test_any_other_result_is_labelled_by_its_state(
    result: tuple[VerificationState, str | None], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record, verified = _verified(WITH_A_DRIFT_CHECK, tmp_path, monkeypatch)
    line = drift_line(_change(record), _with_result(verified, *result))
    assert line.startswith(f"{STATE_LABELS[result[0]]} — ")


@pytest.mark.parametrize("result", [result for result in _RUNTIME_RESULTS if result[0] == "failed"])
def test_a_failed_drift_check_is_said_among_what_remains_uncertain(
    result: tuple[VerificationState, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record, verified = _verified(WITH_A_DRIFT_CHECK, tmp_path, monkeypatch)
    failed = replace(verified, verification=_with_result(verified, *result))
    sentence = property_result_sentence("check_after_deployment", *result)
    assert f"The check after deployment failed. {sentence}" in _uncertain(record, failed)
    assert not any(item.startswith("The check after deployment failed.") for item in _uncertain(record, verified))
