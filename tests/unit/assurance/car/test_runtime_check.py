"""A record of a runtime check: the files it kept, what its scope is, and what its report says.

Every account, resource name and file here is read from the contract's installed vectors, so a change of the vectors
changes these tests with them.
"""

from __future__ import annotations

import copy
import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.common.assertion import CategorySelector, ProcessTarget, ResourceTarget, Stage, ToolSelector
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.coverage_gaps import CountGap
from iltero_schemas.models.common.subjects import CLOUD_IDENTITY_SCHEMES
from iltero_schemas.models.iac.runtime_resolutions import RuntimeResolution
from iltero_schemas.models.iac.runtime_scanner_problems import runtime_scanner_problems
from iltero_schemas.models.iac.sent_document_limits import StageSentLimits
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import set_pointer

from iltero.assurance.car.kept_files import kept_files, kept_problems, record_kept_files
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.rederive import rederive
from iltero.assurance.car.report.collect import build_report
from iltero.assurance.car.report.model import Facts
from iltero.assurance.car.report.words import gap_sentence
from iltero.assurance.car.scope import (
    NO_READING,
    NO_RESOLUTIONS,
    expected_subjects,
    recorded_subjects,
    scope_differences,
)
from iltero.assurance.car.verified import verify_record
from iltero.assurance.evaluation.compile import CompiledIndex, IndexEntry
from iltero.assurance.iac.runtime import kept_files as runtime_kept_files_module
from iltero.assurance.iac.runtime.subjects import kept_targets, local_subjects, resolved_subjects
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.car.collected_events import collected_events, record_resolutions
from tests.unit.assurance.car.conftest import write_kept_files
from tests.unit.assurance.car.runtime_vector_helpers import (
    LOCAL,
    READ_AT,
    TRACKED,
    never_read,
    record_of,
    trusting_the_vector_keys,
)

# The labels of the rows that say whose word a value is.
COVERED = "Accounts and regions the findings name"
EVIDENCE = VECTORS / "scanner_evidence" / "iac"
RECORDS = VECTORS / "records"


def test_runtime_kept_files_hand_the_contract_the_served_and_unresolved_documents(tmp_path: Path) -> None:
    record = record_of(TRACKED, tmp_path)
    change = record.car.change
    assert isinstance(change, IacRuntimeCheck)
    files = record_kept_files(record)
    named = {entry.digest for entry in change.applied_identities} | {change.unresolved_resources_digest}
    assert len(named) == len(change.applied_identities) + 1
    assert set(files.identities) == named
    assert all(digest(data) == key for key, data in files.identities.items())
    scanners = record.car.stages[Stage.RUNTIME].scanners
    assert scanners is not None
    report = scanners.reports[0]
    assert set(files.reports) == {report.report_digest}
    assert set(files.observations) == {report.observations}
    assert runtime_scanner_problems(record.car, change, files) == []


def test_a_kept_runtime_report_over_its_limit_is_left_out(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    record = record_of(TRACKED, tmp_path)
    real = runtime_kept_files_module.sent_document_limits
    one_byte = {
        name: type(limit)(max_bytes=1, max_values=1) for name, limit in real(*_ACTIVITY_STAGE).documents.items()
    }
    monkeypatch.setattr(
        runtime_kept_files_module,
        "sent_document_limits",
        lambda activity, stage: StageSentLimits(documents=one_byte, max_stage_bytes=2),
    )
    files = record_kept_files(record)
    assert files.reports == {} and files.observations == {}
    assert ("stages.runtime.scanners.reports.0", "names observations that are not given or are not observations") in [
        (problem.where, problem.message) for problem in kept_problems(record, files, {})
    ]


_ACTIVITY_STAGE = ("iac_runtime_check", Stage.RUNTIME)


def _cases() -> list[tuple[str, dict[str, Any]]]:
    return [
        (name, case)
        for name in ("tracked_run_runtime_check", "local_run_runtime_check")
        for case in json.loads((EVIDENCE / name / "cases.json").read_text(encoding="utf-8"))
    ]


def _index(document: dict[str, Any]) -> CompiledIndex:
    """The stage's index, as far as finding the assertion documents needs it."""
    named = [ref["ref_id"] for ref in document["evidence_refs"] if ref["ref_id"].endswith(".yaml")]
    return CompiledIndex.model_construct(
        compiler={}, assertions=[IndexEntry.model_construct(document_file=name) for name in named]
    )


@pytest.mark.parametrize(("name", "case"), _cases(), ids=[f"{name}:{case['name']}" for name, case in _cases()])
def test_the_runtime_scanner_evidence_cases_give_their_problems(
    name: str, case: dict[str, Any], tmp_path: Path
) -> None:
    """The files the CLI hands the contract, edited as the case says, give exactly the problems the vector names."""
    # A case says which record it edits when that is not the one its folder is named after.
    vector = f"iac/{case.get('vector', name)}"
    document = json.loads((RECORDS / f"{vector}.json").read_text(encoding="utf-8"))
    files = dict(kept_files_of(vector))
    for pointer, value in case.get("set_record", {}).items():
        set_pointer(document, pointer, copy.deepcopy(value))
    for path, pointer, value in case.get("edit_file", []):
        edited = json.loads(files[path])
        set_pointer(edited, pointer, copy.deepcopy(value))
        files[path] = canonical_bytes(edited)
        for ref in document["evidence_refs"]:
            if ref["path"] == path:
                ref["digest"], ref["size_bytes"] = digest(files[path]), len(files[path])
    root = write_kept_files(tmp_path, files)
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    assert isinstance(car.change, IacRuntimeCheck)
    record = Record(car, document, b"", root, root / "car.json", None, None)
    given = kept_files(record, [_index(document)])
    assert [list(problem) for problem in runtime_scanner_problems(car, car.change, given)] == case["problems"]


@pytest.mark.parametrize("name", [TRACKED, LOCAL])
def test_a_runtime_record_reports_its_reading(name: str, tmp_path: Path) -> None:
    record = record_of(name, tmp_path)
    change = record.car.change
    assert isinstance(change, IacRuntimeCheck)
    report = build_report(
        record,
        verify_record(record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE),
        list_names=False,
    )
    rows = {
        label: value
        for section in report.sections
        for block in section.blocks
        if isinstance(block, Facts)
        for label, value in block.rows
    }
    assert rows["Environment"] == record.car.subject.environment_name
    assert rows[READ_AT] == change.read_at
    assert change.reading_covers[0].accounts[0] in rows[COVERED]
    if record.car.run.opened_by == "local":
        assert rows["Resources of this unit"] == "None. No resource could be tied to the unit."
    else:
        assert rows["Resources of this unit"] == f"{change.resolutions.count} resource" + (
            "" if change.resolutions.count == 1 else "s"
        )
    assert rows["Resources not resolved to any unit"].endswith(("resource", "resources"))
    assert (rows["Applied identities"].startswith("None")) == (not change.applied_identities)


def test_a_runtime_report_names_the_reading_gaps_in_words(tmp_path: Path) -> None:
    """A gap of a runtime stage that the contract does not word is still said as a sentence."""
    record = record_of(LOCAL, tmp_path)
    report = build_report(
        record,
        verify_record(record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE),
        list_names=False,
    )
    text = json.dumps(report, default=lambda value: getattr(value, "__dict__", str(value)))
    assert "Reason: " not in text


def _resolutions(record: Record) -> list[RuntimeResolution]:
    """The resolutions the record's resolution files give."""
    resolved = record_resolutions(record)
    assert resolved is not None
    return resolved


def _runtime_change(record: Record) -> IacRuntimeCheck:
    change = record.car.change
    assert isinstance(change, IacRuntimeCheck)
    return change


def test_runtime_reading_scope_is_the_selected_resolutions(tmp_path: Path) -> None:
    record = record_of(TRACKED, tmp_path)
    change = record.car.change
    assert isinstance(change, IacRuntimeCheck)
    rules = rederive(record, never_read)
    expected, unknown = expected_subjects(record, rules, record_resolutions(record))
    assert unknown == []
    assert list(expected.values()) == [{each.resolution.address for each in _resolutions(record)}]
    assert (
        scope_differences(record, rules, recorded_subjects(collected_events(record)), record_resolutions(record)) == []
    )


@pytest.mark.parametrize("change", ["missing", "extra"])
def test_a_missing_or_extra_subject_is_a_difference_that_names_both_sides(tmp_path: Path, change: str) -> None:
    record = record_of(TRACKED, tmp_path)
    rules = rederive(record, never_read)
    recorded = recorded_subjects(collected_events(record))
    ((assertion, subjects),) = recorded.items()
    expected = sorted(str(subject) for subject in subjects)
    held = set(expected[1:]) if change == "missing" else {*expected, "aws_s3_bucket.not_in_scope"}
    (difference,) = scope_differences(record, rules, {assertion: {*held}}, record_resolutions(record))
    assert difference.field == "subjects" and difference.assertion_id == assertion
    assert difference.recorded == sorted(held) and difference.replayed == expected


def test_in_a_run_the_tool_opened_the_scope_is_the_selected_resources_the_report_names(tmp_path: Path) -> None:
    record = record_of(LOCAL, tmp_path)
    rules = rederive(record, never_read)
    expected, _ = expected_subjects(record, rules, record_resolutions(record))
    named = {recorded for event in collected_events(record) if (recorded := event.subject.identities[0].value)}
    assert named != set() and list(expected.values()) == [named]
    assert (
        scope_differences(record, rules, recorded_subjects(collected_events(record)), record_resolutions(record)) == []
    )


def test_a_rule_that_selects_another_type_has_no_subject_among_the_resolutions(tmp_path: Path) -> None:
    record = record_of(TRACKED, tmp_path)
    change = record.car.change
    assert isinstance(change, IacRuntimeCheck) and change.resolutions.count
    other = ResourceTarget(
        kind="resource", resources=[ToolSelector(tool="terraform", provider="aws", resource_types=["aws_s3_bucket"])]
    )
    assert resolved_subjects({"A": other}, ("A",), record_resolutions(record)) == {"A": set()}


def _subjects_the_events_name(record: Record, *, by_cloud_identifier: bool) -> dict[str, set[str]]:
    """What the contract wrote into the record's events: for each assertion, the resources its events are about, by the
    cloud identifier or by the address in the unit."""
    named: dict[str, set[str]] = {}
    for event in collected_events(record):
        for identity in event.subject.identities:
            if (identity.scheme in CLOUD_IDENTITY_SCHEMES) == by_cloud_identifier:
                named.setdefault(event.assertion.id, set()).add(identity.value)
    return named


def test_each_rule_of_a_tracked_runtime_check_selects_the_resolutions_its_events_are_about(tmp_path: Path) -> None:
    record = record_of(TRACKED, tmp_path)
    change = record.car.change
    assert isinstance(change, IacRuntimeCheck)
    ids = rederive(record, never_read).stages[Stage.RUNTIME]
    targets = kept_targets(record, Stage.RUNTIME, ids)
    assert ids and set(targets) == set(ids)
    named = _subjects_the_events_name(record, by_cloud_identifier=False)
    assert set(named) == set(ids)
    assert resolved_subjects(targets, ids, record_resolutions(record)) == named


def test_each_rule_of_a_local_runtime_check_selects_the_identifiers_its_events_are_about(tmp_path: Path) -> None:
    record = record_of(LOCAL, tmp_path)
    change = record.car.change
    assert isinstance(change, IacRuntimeCheck)
    ids = rederive(record, never_read).stages[Stage.RUNTIME]
    targets = kept_targets(record, Stage.RUNTIME, ids)
    assert ids and set(targets) == set(ids)
    named = _subjects_the_events_name(record, by_cloud_identifier=True)
    assert set(named) == set(ids)
    assert local_subjects(record, change, targets, ids) == named


def test_a_runtime_gap_is_said_in_the_contract_free_words_the_report_holds() -> None:
    assert (
        gap_sentence(CountGap(kind="not_in_the_reading", count=1, stage=None))
        == "Some resources of the unit were not in the scanner's report. No check of this stage applies to their type. "
        "(1 resource)"
    )
    assert (
        gap_sentence(CountGap(kind="read_before_the_applied_identities", count=2, stage=None))
        == "The scanner's report was made before the unit's applied "
        "identities document was recorded. Some resources of the "
        "unit could not be compared with that report. No check of this stage applies to their type. (2 resources)"
    )


def test_the_gap_of_the_tracked_runtime_record_is_said_in_words(tmp_path: Path) -> None:
    record = record_of(TRACKED, tmp_path)
    (gap,) = record.car.stages[Stage.RUNTIME].coverage.gaps
    assert gap_sentence(gap) == (
        "Some resources of the unit were not in the scanner's report. No "
        "check of this stage applies to their type. (1 resource)"
    )


def test_a_categories_only_selector_selects_no_resource(tmp_path: Path) -> None:
    record = record_of(TRACKED, tmp_path)
    change = record.car.change
    assert isinstance(change, IacRuntimeCheck) and change.resolutions.count
    by_category = ProcessTarget.model_construct(
        kind="change", resources=[CategorySelector(provider="aws", categories=["rds_instance"])]
    )
    assert resolved_subjects({"A": by_category}, ("A",), record_resolutions(record)) == {"A": set()}
    assert local_subjects(record, change, {"A": by_category}, ("A",)) == {"A": set()}


def test_a_local_runtime_record_whose_kept_report_is_missing_has_a_scope_difference(tmp_path: Path) -> None:
    record = record_of(LOCAL, tmp_path)
    scanners = record.car.stages[Stage.RUNTIME].scanners
    assert scanners is not None
    (tmp_path / "units" / "database" / "runtime" / f"sha256-{scanners.reports[0].report_digest[7:]}").unlink()
    _, unknown = expected_subjects(record, rederive(record, never_read), record_resolutions(record))
    assert [(each.field, each.replayed) for each in unknown] == [("report_digest", NO_READING)]


def _file_of(record: Record, digest_named: str) -> Path:
    return record.root / next(ref.path for ref in record.car.evidence_refs if ref.digest == digest_named)


def _applied(record: Record) -> str:
    change = record.car.change
    assert isinstance(change, IacRuntimeCheck)
    return change.applied_identities[0].digest


def _delete_applied(record: Record) -> None:
    _file_of(record, _applied(record)).unlink()


def _delete_unresolved(record: Record) -> None:
    change = record.car.change
    assert isinstance(change, IacRuntimeCheck)
    _file_of(record, change.unresolved_resources_digest).unlink()


def _edit_unresolved(record: Record) -> None:
    change = record.car.change
    assert isinstance(change, IacRuntimeCheck)
    path = _file_of(record, change.unresolved_resources_digest)
    edited = json.loads(path.read_bytes())
    edited["resources"] = []
    path.write_bytes(canonical_bytes(edited))


def _symlink_report(record: Record) -> None:
    scanners = record.car.stages[Stage.RUNTIME].scanners
    assert scanners is not None
    path = _file_of(record, scanners.reports[0].report_digest)
    real = path.with_name("real-report.json")
    real.write_bytes(path.read_bytes())
    path.unlink()
    path.symlink_to(real)


@pytest.mark.parametrize(
    "damage", [_delete_applied, _delete_unresolved, _edit_unresolved, _symlink_report], ids=lambda f: f.__name__
)
def test_a_runtime_record_whose_kept_file_is_missing_or_changed_fails_verification(
    damage: Callable[[Record], None], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trusting_the_vector_keys(monkeypatch)
    record = record_of(TRACKED, tmp_path)
    assert (
        verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).exit_code
        is ExitCode.OK
    )
    damage(record)
    result = verify_record(
        load_record(tmp_path), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert result.problems
    assert result.exit_code is ExitCode.INTEGRITY_FAILED


def _unresolved_row(record: Record) -> str:
    report = build_report(
        record,
        verify_record(record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE),
        list_names=False,
    )
    rows = {
        label: value
        for section in report.sections
        for block in section.blocks
        if isinstance(block, Facts)
        for label, value in block.rows
    }
    return rows["Resources not resolved to any unit"]


@pytest.mark.parametrize("damage", [_delete_unresolved, _edit_unresolved], ids=lambda f: f.__name__)
def test_an_unresolved_resources_document_that_is_missing_or_changed_is_said_not_readable(
    damage: Callable[[Record], None], tmp_path: Path
) -> None:
    record = record_of(TRACKED, tmp_path)
    assert not _unresolved_row(record).startswith("Not readable")
    damage(record)
    assert _unresolved_row(load_record(tmp_path)).startswith("Not readable")


def test_a_run_whose_resolution_files_are_missing_has_no_known_subjects_and_a_scope_difference(
    tmp_path: Path,
) -> None:
    record = record_of(TRACKED, tmp_path)
    for folder in record.root.rglob("resolutions"):
        shutil.rmtree(folder)
    other = ResourceTarget(
        kind="resource", resources=[ToolSelector(tool="terraform", provider="aws", resource_types=["aws_s3_bucket"])]
    )
    assert resolved_subjects({"A": other}, ("A",), record_resolutions(record)) is None
    _, unknown = expected_subjects(record, rederive(record, never_read), record_resolutions(record))
    assert [(each.field, each.replayed) for each in unknown] == [("resolutions", NO_RESOLUTIONS)]
