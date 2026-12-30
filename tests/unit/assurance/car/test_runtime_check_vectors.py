"""The runtime check records the contract ships: each is verified and reported as the contract's reports say, scoped,
worded, and refused when a file it names is damaged.

Every account, resource name and file here is read from the contract's installed vectors.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.coverage_gaps import SELECTED_TYPE_GAP_KINDS, CountGap
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_reports import REPORT_VECTORS, report_source, vector_reader_signing_keys_file
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys
from iltero_schemas.vectors.vector_signing_keys import vector_signing_keys

from iltero.assurance.car.assertion_index import cited_index
from iltero.assurance.car.loaded_record import Problem, Record, load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE, RecordsToCompare
from iltero.assurance.car.rederive import rederive
from iltero.assurance.car.report.collect import build_report
from iltero.assurance.car.report.model import Facts
from iltero.assurance.car.report.words import RUNTIME_GAPS, gap_sentence
from iltero.assurance.car.scope import NO_TARGET, expected_subjects, recorded_subjects, scope_differences
from iltero.assurance.car.verified import verify_record
from iltero.assurance.evaluation.compile import CompiledIndex
from iltero.assurance.iac.runtime import subjects as subjects_module
from iltero.assurance.iac.runtime.reading import EMPTY_READING_SENTENCE
from iltero.assurance.iac.runtime.report import NONE_TIED_SENTENCE, IacRuntimeCheckReport
from iltero.assurance.iac.runtime.subjects import kept_reading
from iltero.core.exceptions import InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.unit.assurance.car.collected_events import collected_events, record_resolutions
from tests.unit.assurance.car.conftest import sample_record_folder
from tests.unit.assurance.car.runtime_vector_helpers import (
    LOCAL,
    READ_AT,
    TRACKED,
    never_read,
    record_of,
    trusting_the_vector_keys,
)

RECORDS = VECTORS / "records"

# Every runtime check record the contract ships, with the reports it ships of it: one read with the run statement the
# server signed for it, and one without.
_RUNTIME_RECORDS = {
    "iac/tracked_run_runtime_check": (
        "tracked_run_runtime_check_with_its_run_statement",
        "tracked_run_runtime_check_without_its_run_statement",
    ),
    "iac/tracked_run_runtime_check_missed_instance": ("runtime_check_missed_instance_with_its_run_statement", None),
    "iac/tracked_run_runtime_check_failed_and_missed_instance": (
        "runtime_check_failed_and_missed_instance_with_its_run_statement",
        None,
    ),
    "iac/tracked_run_runtime_check_read_before_the_applied_identities": (
        "runtime_check_read_before_the_applied_identities_with_its_run_statement",
        None,
    ),
    "iac/tracked_run_runtime_check_without_a_cloud_identifier": (
        "runtime_check_without_a_cloud_identifier_with_its_run_statement",
        None,
    ),
    "iac/tracked_run_runtime_check_withheld_beside_a_passing_resource": (
        "runtime_check_withheld_beside_a_passing_resource_with_its_run_statement",
        None,
    ),
    "iac/tracked_run_runtime_check_no_applied_identities": (
        "runtime_check_no_applied_identities_with_its_run_statement",
        None,
    ),
    "iac/tracked_run_runtime_check_applied_identities_older_than_the_latest_apply": (
        "runtime_check_applied_identities_older_than_the_latest_apply_with_its_run_statement",
        None,
    ),
    "iac/tracked_run_runtime_check_assertion_without_a_scanner_check": (None, None),
    "iac/tracked_run_runtime_check_empty_reading_no_applied_identities": (None, None),
    "iac/tracked_run_runtime_check_empty_reading": ("runtime_check_empty_reading_with_its_run_statement", None),
    "iac/tracked_run_runtime_check_empty_reading_no_selected_type": (
        "runtime_check_empty_reading_no_selected_type_with_its_run_statement",
        None,
    ),
    "iac/tracked_run_runtime_check_with_a_drift_check": (
        "runtime_check_with_a_drift_check_with_its_run_statement",
        None,
    ),
    "iac/tracked_run_runtime_check_drift_state_moved": (None, None),
    "iac/tracked_run_runtime_check_drift_on_a_withheld_address": (None, None),
    "iac/tracked_run_runtime_check_drift_on_a_resource_deleted_outside_terraform": (None, None),
    "iac/local_run_runtime_check": (None, "local_run_runtime_check"),
    "iac/local_run_runtime_check_empty_reading": (None, "local_run_runtime_check_empty_reading"),
    "iac/local_run_runtime_check_naming_no_selected_category": (None, None),
}
_REPORTS = VECTORS / "reports" / "iac"


def _runtime_report_cases() -> list[Any]:
    return [
        pytest.param(vector, report, with_statement, id=f"{vector}:{'statement' if with_statement else 'alone'}")
        for vector, reports in _RUNTIME_RECORDS.items()
        for with_statement, report in zip((True, False), reports, strict=True)
        if report is not None
    ]


# Why an evaluation decided nothing. These reasons are worded with the other reasons of an evaluation.
_REASONS = {"subject_unresolved", "evaluator_unavailable"}


def test_the_gap_words_cover_every_gap_kind_the_runtime_records_hold(tmp_path: Path) -> None:
    kinds: set[str] = set()
    for vector in _RUNTIME_RECORDS:
        record = record_of(vector, tmp_path / vector.replace("/", "_"))
        kinds |= {gap.kind for gap in record.car.stages[Stage.RUNTIME].coverage.gaps} - _REASONS
    assert kinds == set(RUNTIME_GAPS)


def test_every_runtime_check_record_the_contract_ships_is_covered() -> None:
    shipped = {f"iac/{path.stem}" for path in (RECORDS / "iac").glob("*runtime_check*.json")}
    assert shipped == set(_RUNTIME_RECORDS)
    # A report of a run statement case reads a record the statement case builds, not a shipped record.
    named = {
        path.name
        for path in _REPORTS.glob("*runtime_check*.json")
        if "vector" in REPORT_VECTORS[f"iac/{path.name}"]["record"]
        and not REPORT_VECTORS[f"iac/{path.name}"].get("without_evaluation_files")
        and not REPORT_VECTORS[f"iac/{path.name}"].get("without_resolution_files")
    }
    shipped_reports = {report for pair in _RUNTIME_RECORDS.values() for report in pair if report is not None}
    assert named == {f"verification_report_{report}.json" for report in shipped_reports}


@pytest.mark.parametrize(("vector", "report", "with_statement"), _runtime_report_cases())
def test_the_report_of_a_runtime_check_record_is_the_contract_s(
    vector: str, report: str, with_statement: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The CLI's verify path gives, for each runtime check record, the report the contract ships: its trust level, the
    run statement it holds, and every property."""
    keys = run_statement_vector_keys() if with_statement else vector_signing_keys()
    trusted = vector_reader_signing_keys_file(keys)
    trust_keys(monkeypatch, trusted.keys)
    record = record_of(vector, tmp_path)
    statement = (VECTORS / "run_statements" / f"{vector}.json").read_bytes() if with_statement else None
    verified = verify_record(
        record, signing_keys_source(), statement, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert verified.problems == ()
    expected = json.loads((_REPORTS / f"verification_report_{report}.json").read_text(encoding="utf-8"))
    found = verified.verification.model_dump(mode="json", by_alias=True)
    # The metadata holds when and by which version the report was made.
    assert {key: value for key, value in found.items() if key != "metadata"} == {
        key: value for key, value in expected.items() if key != "metadata"
    }


_WITHOUT_RUNTIME_FILES = {
    name: source
    for name, source in REPORT_VECTORS.items()
    if "runtime_check" in name and (source.get("without_evaluation_files") or source.get("without_resolution_files"))
}


def test_the_reports_of_records_without_their_runtime_check_files_are_all_covered() -> None:
    assert len(_WITHOUT_RUNTIME_FILES) == 5


@pytest.mark.parametrize("name", sorted(_WITHOUT_RUNTIME_FILES))
def test_the_report_of_a_runtime_check_record_without_its_files_is_the_contract_s(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the evaluation or resolution files left out, verify gives the report the contract ships: the checks that
    need every file are not decided, and the rest hold."""
    source = _WITHOUT_RUNTIME_FILES[name]
    vector = source["record"]["vector"].removesuffix(".json")
    trusted = vector_reader_signing_keys_file(run_statement_vector_keys())
    trust_keys(monkeypatch, trusted.keys)
    record = record_of(vector, tmp_path)
    left_out = "evaluations" if source.get("without_evaluation_files") else "resolutions"
    for each in (tmp_path / "units").rglob(left_out):
        shutil.rmtree(each)
    given = source.get("run_statement")
    statement = None if given is None else (VECTORS / "run_statements" / given["vector"]).read_bytes()
    given = report_source("iac", source)
    others = RecordsToCompare(
        given.other_records,
        given.every_accepted_record_required,
        given.records_given_with_a_wrong_file,
        given.records_not_read,
    )
    verified = verify_record(record, signing_keys_source(), statement, cited_files_hold=True, compare_with=others)
    assert verified.problems == verified.files_not_given != ()
    assert verified.not_decided
    assert verified.exit_code is ExitCode.INTEGRITY_FAILED
    expected = json.loads((_REPORTS / Path(name).name).read_text(encoding="utf-8"))
    found = verified.verification.model_dump(mode="json", by_alias=True)
    assert {key: value for key, value in found.items() if key != "metadata"} == {
        key: value for key, value in expected.items() if key != "metadata"
    }


@pytest.mark.parametrize("vector", list(_RUNTIME_RECORDS))
def test_each_runtime_check_record_is_reported_scoped_and_worded(vector: str, tmp_path: Path) -> None:
    """Every runtime check record the contract ships is reported, has the scope it names, and says each of its gaps in
    the words the report holds."""
    record = record_of(vector, tmp_path)
    rules = rederive(record, never_read)
    assert (
        scope_differences(record, rules, recorded_subjects(collected_events(record)), record_resolutions(record)) == []
    )
    report = build_report(
        record,
        verify_record(record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE),
        list_names=False,
    )
    assert report.sections
    for gap in record.car.stages[Stage.RUNTIME].coverage.gaps:
        assert gap.kind in RUNTIME_GAPS or gap.kind in _REASONS
        if gap.kind in RUNTIME_GAPS:
            assert gap_sentence(gap).startswith(RUNTIME_GAPS[gap.kind])


_SELECTED_TYPE_SENTENCES = {
    "not_in_the_reading_of_a_selected_type": (
        "Some resources of the unit were not in the scanner's report. "
        "A check this stage required applies to their type, so it could not be made on them. (2 resources)"
    ),
    "read_before_the_applied_identities_of_a_selected_type": (
        "The scanner's report was made before the unit's applied identities document was recorded. "
        "Some resources of the unit could not be compared with that report. "
        "A check this stage required applies to their type, so it could not be made on them. (2 resources)"
    ),
    "without_a_cloud_identifier_of_a_selected_type": (
        "Some resources in the unit's applied identities document have no cloud identifier. "
        "A check this stage required applies to their type, so it could not be made on them. (2 resources)"
    ),
    "withheld_by_the_server_of_a_selected_type": (
        "The server did not let this check use some resources in the unit's applied identities document, because "
        "another stack, environment or unit also claims them. "
        "A check this stage required applies to their type, so it could not be made on them. (2 resources)"
    ),
}


def test_the_gaps_of_a_selected_type_are_said_in_words() -> None:
    assert set(_SELECTED_TYPE_SENTENCES) == SELECTED_TYPE_GAP_KINDS
    for kind, sentence in _SELECTED_TYPE_SENTENCES.items():
        assert gap_sentence(CountGap(kind=kind, count=2, stage=None)) == sentence


@pytest.mark.parametrize("vector", [name for name in _RUNTIME_RECORDS if "empty_reading" in name])
def test_a_runtime_check_with_an_empty_reading_keeps_no_report_and_no_reading_time(vector: str, tmp_path: Path) -> None:
    record = record_of(vector, tmp_path)
    change = record.car.change
    assert isinstance(change, IacRuntimeCheck)
    scanners = record.car.stages[Stage.RUNTIME].scanners
    assert change.read_at is None and (scanners is None or scanners.reports == [])
    assert kept_reading(record, change) is None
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
    assert rows[READ_AT].startswith("Not given. The pipeline said the scanner wrote no report.")


def _first_assertion_file(record: Record) -> Path:
    return record.root / next(ref.path for ref in record.car.evidence_refs if ref.path.endswith(".yaml"))


@pytest.mark.parametrize("name", [TRACKED, LOCAL])
def test_a_rule_whose_kept_assertion_document_is_removed_has_a_scope_difference(name: str, tmp_path: Path) -> None:
    record = record_of(name, tmp_path)
    rules = rederive(record, never_read)
    _first_assertion_file(record).unlink()
    _, unknown = expected_subjects(record, rules, record_resolutions(record))
    assert [(each.field, each.replayed) for each in unknown] == [("target", NO_TARGET)]


@pytest.mark.parametrize("name", [TRACKED, LOCAL])
def test_a_rule_whose_kept_assertion_document_is_corrupt_has_a_scope_difference(name: str, tmp_path: Path) -> None:
    record = record_of(name, tmp_path)
    rules = rederive(record, never_read)
    _first_assertion_file(record).write_bytes(b"{{{ not a document")
    _, unknown = expected_subjects(record, rules, record_resolutions(record))
    assert [(each.field, each.replayed) for each in unknown] == [("target", NO_TARGET)]


def test_a_runtime_record_whose_assertion_document_is_missing_fails_verification_with_exit_nine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trusting_the_vector_keys(monkeypatch)
    record = record_of(TRACKED, tmp_path)
    _first_assertion_file(record).unlink()
    result = verify_record(
        load_record(tmp_path), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert ("change.evaluations.checks.0.assertion", "names an assertion document that is not given") in [
        (problem.where, problem.message) for problem in result.problems
    ]
    assert result.exit_code is ExitCode.INTEGRITY_FAILED


def _with_read_at(name: str, value: str | None, folder: Path) -> Path:
    path = sample_record_folder(f"{name}.json", folder)
    document = json.loads(path.read_text(encoding="utf-8"))
    document["change"]["read_at"] = value
    path.write_text(json.dumps(document), encoding="utf-8")
    return path.parent


@pytest.mark.parametrize(
    ("name", "value"),
    [
        (TRACKED, None),
        ("iac/tracked_run_runtime_check_empty_reading", "2026-12-04T21:06:49Z"),
        ("iac/local_run_runtime_check_empty_reading", "2026-12-04T21:06:49Z"),
    ],
    ids=["a_report_kept_with_no_time", "tracked_no_report_with_a_time", "local_no_report_with_a_time"],
)
def test_a_record_whose_reading_time_and_report_disagree_is_refused_as_invalid_input(
    name: str, value: str | None, tmp_path: Path
) -> None:
    with pytest.raises(InvalidInputError) as refused:
        load_record(_with_read_at(name, value, tmp_path))
    assert refused.value.code is ExitCode.INVALID_INPUT
    assert "a runtime check names the time" in refused.value.message


@pytest.mark.parametrize("vector", [name for name in _RUNTIME_RECORDS if "empty_reading" in name])
def test_an_empty_reading_is_said_beyond_the_reading_time_row(
    vector: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trusting_the_vector_keys(monkeypatch)
    record = record_of(vector, tmp_path)
    assert IacRuntimeCheckReport().uncertain(record.car) == [EMPTY_READING_SENTENCE, *_tied(record)]
    verified = verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert verified.problems == ()
    claims = {claim.key: claim.value for claim in verified.claims}
    assert claims["drift_check"].startswith("NOT SUPPLIED — ")
    assert claims["drift_check"].endswith(EMPTY_READING_SENTENCE)


def _tied(record: Record) -> list[str]:
    """What a run of the CLI's own adds to the uncertain list: it could tie no resource to the unit."""
    return [NONE_TIED_SENTENCE] if record.car.run.opened_by == "local" else []


@pytest.mark.parametrize("vector", [name for name in _RUNTIME_RECORDS if "empty_reading" not in name])
def test_a_reading_that_names_resources_is_not_said_to_be_empty(
    vector: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trusting_the_vector_keys(monkeypatch)
    record = record_of(vector, tmp_path)
    assert IacRuntimeCheckReport().uncertain(record.car) == _tied(record)
    verified = verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    claims = {claim.key: claim.value for claim in verified.claims}
    assert EMPTY_READING_SENTENCE not in claims["drift_check"]


@pytest.mark.parametrize(
    ("vector", "said"),
    [
        ("iac/tracked_run_runtime_check_empty_reading_no_selected_type", True),
        ("iac/tracked_run_runtime_check_no_applied_identities", False),
        ("iac/local_run_runtime_check_naming_no_selected_category", False),
    ],
)
def test_only_a_check_that_does_not_apply_is_said_to_apply_to_no_subject(
    vector: str, said: bool, tmp_path: Path
) -> None:
    """A check the stage could not decide names no subject either, and the report never calls it one with none."""
    record = record_of(vector, tmp_path)
    text = str(
        build_report(
            record,
            verify_record(
                record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
            ),
            list_names=False,
        )
    )
    assert ("applied to no subject in scope" in text) == said


def test_a_local_run_says_why_an_assertion_names_no_resource(tmp_path: Path) -> None:
    record = record_of("iac/local_run_runtime_check_naming_no_selected_category", tmp_path)
    (paragraph,) = IacRuntimeCheckReport().change_blocks(record)
    assert paragraph.text.endswith("is listed once as not evaluated, without a resource.")


def test_a_rule_whose_kept_document_is_not_an_assertion_has_no_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = record_of(TRACKED, tmp_path)
    rules = rederive(record, never_read)
    index = cited_index(record, Stage.RUNTIME)
    assert not isinstance(index, Problem)
    not_an_assertion = {entry.document_digest: {"kind": "Nothing"} for entry in index.assertions}
    monkeypatch.setattr(subjects_module, "record_kept_files", lambda *_: SimpleNamespace(assertions=not_an_assertion))
    _, unknown = expected_subjects(record, rules, record_resolutions(record))
    assert [(each.field, each.replayed) for each in unknown] == [("target", NO_TARGET)]


def test_a_kept_hand_written_rule_at_the_runtime_stage_has_no_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A runtime check evaluates no hand-written rule, so the scope check reads only assertions and finds no target."""
    record = record_of(TRACKED, tmp_path)
    rules = rederive(record, never_read)
    index = cited_index(record, Stage.RUNTIME)
    assert not isinstance(index, Problem)
    entry = {
        "title": "A database is encrypted",
        "assertion": {"id": "ACME.IAC.RESOURCE.AWS.RDS.ENCRYPTED", "version": "1.0.0"},
        "stage": "runtime",
        "target": {
            "kind": "resource",
            "resources": [{"tool": "terraform", "provider": "aws", "resource_types": ["aws_db_instance"]}],
        },
        "file": "encrypted.rego",
    }
    declared = CompiledIndex.model_construct(
        assertions=[entry_.model_copy(update={"assertion_source": "custom_rego"}) for entry_ in index.assertions]
    )
    monkeypatch.setattr(subjects_module, "cited_index", lambda *_: declared)
    kept = {each.document_digest: entry for each in index.assertions}
    monkeypatch.setattr(subjects_module, "record_kept_files", lambda *_: SimpleNamespace(assertions=kept))
    _, unknown = expected_subjects(record, rules, record_resolutions(record))
    assert [(each.field, each.replayed) for each in unknown] == [("target", NO_TARGET)]


def test_a_runtime_check_opens_its_report_with_the_empty_reading_only_when_the_reading_is_empty(tmp_path: Path) -> None:
    said = "The pipeline said the scanner wrote no report. The check changed nothing."
    for vector in _RUNTIME_RECORDS:
        record = record_of(vector, tmp_path / vector.replace("/", "_"))
        (paragraph,) = IacRuntimeCheckReport().change_blocks(record)
        assert paragraph.text.startswith(said) == ("empty_reading" in vector)
        if "empty_reading" in vector and "local" in vector:
            assert "Each evaluation names no resource and is listed as not evaluated" in paragraph.text
