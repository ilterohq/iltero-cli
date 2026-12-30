"""The files a record kept for its scanner verdicts, found and read the way the contract's reader check needs them.

The record is the contract's scanned record vector, laid out on disk with the files its stage kept.
"""

from __future__ import annotations

import copy
import dataclasses
import json
from pathlib import Path
from typing import Any, get_args

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.kept_input_reader import INPUT_NOT_GIVEN
from iltero_schemas.models.common.kept_inputs import ANOTHER_ENVIRONMENT
from iltero_schemas.models.iac.plan_stage_recount import READING_NOT_GIVEN
from iltero_schemas.models.iac.scanner_result_problems import scanner_evidence_problems
from iltero_schemas.models.iac.tool_names import PLAN_COLLECTORS
from iltero_schemas.models.image.cited_scans import CitedField
from iltero_schemas.scanner_check_mappings.iac.load import load_scanner_check_mapping
from iltero_schemas.scanner_check_mappings.iac.shipped import SHIPPED_MAPPING
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.change import iac_change
from iltero.assurance.car.kept_files import CITED_FIELDS, kept_files, kept_problems, record_kept_files
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.evaluation.compile import CompiledIndex, IndexEntry
from tests.conftest import shipped_file
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.car.cited_scan_deploy import (
    COUNTS,
    MANIFEST,
    PLATFORM,
    REPORT,
    TRIVY_REPORT,
    write_scanned_deploy,
)
from tests.unit.assurance.car.conftest import write_kept_files

KEPT = Path(str(VECTORS / "scanner_evidence" / "iac" / "local_run_scanned"))
DOCUMENT: dict[str, Any] = json.loads((VECTORS / "records" / "iac" / "local_run_scanned.json").read_bytes())
CAR_ = CAR.model_validate(DOCUMENT)
# The project's own scanner check mapping the record applies beside the one Iltero ships.
PROJECT_MAPPING = load_scanner_check_mapping(
    (Path(str(VECTORS / "scanner_check_mappings" / "iac")) / "payments.json").read_text(encoding="utf-8")
)


def _path(ref_id: str) -> str:
    return next(ref["path"] for ref in DOCUMENT["evidence_refs"] if ref["ref_id"] == ref_id)


def _collector(tool: str) -> str:
    return next(ref["path"] for ref in DOCUMENT["evidence_refs"] if ref["collector"]["tool"] == tool)


def _laid_out(root: Path) -> Record:
    """The record and the files its plan stage kept, each at the path the record names."""
    files = {
        _path("scanner-check-mapping.json"): canonical_bytes(SHIPPED_MAPPING.model_dump(mode="json", by_alias=True)),
        _path("project-scanner-check-mapping.json"): canonical_bytes(
            PROJECT_MAPPING.model_dump(mode="json", by_alias=True)
        ),
        _collector("terraform_plan"): (KEPT / "plan.json").read_bytes(),
        _collector("checkov"): (KEPT / "checkov_report.json").read_bytes(),
        _collector("trivy"): (KEPT / "trivy_report.json").read_bytes(),
        _path("checkov-observations.json"): (KEPT / "checkov_observations.json").read_bytes(),
        _path("trivy-observations.json"): (KEPT / "trivy_observations.json").read_bytes(),
    }
    for ref in DOCUMENT["evidence_refs"]:
        if ref["ref_id"].endswith("@1.0.0.yaml"):
            files[ref["path"]] = (shipped_file(ref["ref_id"].replace("@1.0.0", ""))).read_bytes()
    for name, data in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(data)
    return Record(CAR_, DOCUMENT, b"", root, root / "car.json", None, None)


def _index() -> CompiledIndex:
    """The stage's index, as far as finding the assertion documents needs it."""
    documents = [ref["ref_id"] for ref in DOCUMENT["evidence_refs"] if ref["ref_id"].endswith("@1.0.0.yaml")]
    entries = [IndexEntry.model_construct(document_file=name) for name in documents]
    return CompiledIndex.model_construct(compiler={}, assertions=entries)


def test_the_kept_files_of_a_genuine_record_leave_the_contract_nothing_to_report(tmp_path: Path) -> None:
    files = kept_files(_laid_out(tmp_path), [_index()])
    assert set(files.scanner_check_mappings) == {
        _path("scanner-check-mapping.json"),
        _path("project-scanner-check-mapping.json"),
    }
    assert set(files.observations) == {_path("checkov-observations.json"), _path("trivy-observations.json")}
    assert len(files.reports) == 2 and len(files.plans) == 1 and len(files.assertions) == 5
    assert scanner_evidence_problems(CAR_, files) == []


def test_a_kept_report_that_is_not_there_is_reported_by_the_contract(tmp_path: Path) -> None:
    record = _laid_out(tmp_path)
    (tmp_path / _collector("checkov")).unlink()
    problems = scanner_evidence_problems(CAR_, kept_files(record, [_index()]))
    assert ("stages.plan.scanners.reports.0", "names a report that is not given") in problems


def test_a_kept_file_that_is_not_json_is_left_out_and_reported(tmp_path: Path) -> None:
    record = _laid_out(tmp_path)
    (tmp_path / _path("scanner-check-mapping.json")).write_bytes(b"{not json")
    problems = scanner_evidence_problems(CAR_, kept_files(record, [_index()]))
    assert any(where.startswith("stages.plan.scanners.scanner_check_mappings.") for where, _ in problems)


def test_a_record_with_no_scanner_evidence_has_no_kept_file_problem(recorded: Path) -> None:
    record = load_record(recorded / "units" / "root")
    assert kept_problems(record, record_kept_files(record), {}) == []


_LOCAL_RUN = json.loads((VECTORS / "records" / "iac" / "local_run.json").read_bytes())


def _input_problems(root: Path) -> list[tuple[str, str]]:
    record = Record(CAR.model_validate(_LOCAL_RUN), _LOCAL_RUN, b"", root, root / "car.json", None, None)
    files = record_kept_files(record)
    return [
        (problem.where, problem.message)
        for problem in kept_problems(record, files, {})
        if problem.message == INPUT_NOT_GIVEN
    ]


def test_every_input_the_evaluator_read_is_handed_to_the_contract_from_the_record_s_files(tmp_path: Path) -> None:
    assert _input_problems(write_kept_files(tmp_path, kept_files_of("iac/local_run"))) == []


def test_an_evaluation_whose_kept_input_is_missing_is_a_problem(tmp_path: Path) -> None:
    """Each evaluation the policy evaluator decided names its input, so each one without it is listed."""
    decided = [index for index, event in enumerate(_LOCAL_RUN["events"]) if event["provenance"]["input_digest"]]
    assert {where for where, _ in _input_problems(tmp_path)} == {
        f"events.{index}.provenance.input_digest" for index in decided
    }


def test_an_evaluation_whose_kept_input_names_another_environment_than_the_record_is_a_problem(tmp_path: Path) -> None:
    """A record that says its run was for another environment than its inputs were evaluated for is caught."""
    moved = copy.deepcopy(_LOCAL_RUN)
    moved["subject"]["environment"]["name"] = "staging"
    # The change digest covers the environment's name too, so the record is read as verify reads it, without stopping
    # at that first problem.
    car = CAR.model_validate(moved, context={SKIP_INTEGRITY_CHECKS: True})
    folder = write_kept_files(tmp_path, kept_files_of("iac/local_run"))
    record = Record(car, moved, b"", folder, folder / "car.json", None, None)
    files = record_kept_files(record)
    messages = {problem.message for problem in kept_problems(record, files, {})}
    assert ANOTHER_ENVIRONMENT in messages


def test_a_tool_run_whose_kept_plan_is_gone_has_a_plan_digest_no_reader_can_work_out(recorded: Path) -> None:
    """A local run names its plan by the digest of the kept redacted copy, so verify works it out again from
    that file. Without the file, the digest is a problem."""
    record = load_record(recorded / "units" / "root")
    assert record.car.run.opened_by == "local"
    assert not [
        problem
        for problem in verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        if problem.where == "change.plan.digest"
    ]
    kept = next(ref for ref in record.car.evidence_refs if ref.collector.tool in PLAN_COLLECTORS.values())
    (recorded / kept.path).unlink()
    problems = verify_record(
        load_record(recorded / "units" / "root"),
        signing_keys_source(),
        None,
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    ).problems
    assert any(
        problem.where == "change.plan.digest"
        and "is not the digest of a redacted plan the record keeps" in problem.message
        for problem in problems
    ), problems


def test_a_tool_run_whose_plan_digest_was_edited_is_reported_though_its_kept_plan_is_intact(recorded: Path) -> None:
    """Verify works the digest out again from the kept copy, so a digest that names another plan is a problem."""
    unit = recorded / "units" / "root"
    car = json.loads((unit / "car.json").read_bytes())
    # The record must still hold together, so every event names the same edited plan.
    edited = "sha256:" + "0" * 64
    car["change"]["plan"]["digest"] = edited
    for event in car["events"]:
        event["provenance"]["checked_content"]["digest"] = edited
    (unit / "car.json").write_bytes(canonical_bytes(car))
    problems = verify_record(
        load_record(unit), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).problems
    assert any(
        problem.where == "change.plan.digest"
        and "is not the digest of a redacted plan the record keeps" in problem.message
        for problem in problems
    ), problems


def test_a_deploy_reads_the_files_its_accepted_build_cites(tmp_path: Path) -> None:
    files = record_kept_files(load_record(write_scanned_deploy(tmp_path)))
    # Two reports for one platform image, and package counts for the Grype scan only.
    assert files.reports == {digest(REPORT): REPORT, digest(TRIVY_REPORT): TRIVY_REPORT}
    assert files.platform_manifests == {PLATFORM: MANIFEST}
    assert files.package_counts == {digest(COUNTS): COUNTS}


def test_every_cited_file_kind_of_the_contract_has_a_kept_files_field() -> None:
    assert set(CITED_FIELDS) == set(get_args(CitedField))
    assert set(CITED_FIELDS.values()) <= {field.name for field in dataclasses.fields(KeptFiles)}


def test_the_plan_stage_s_reading_of_the_plan_is_handed_over_as_its_bytes(recorded: Path) -> None:
    record = load_record(recorded / "units" / "root")
    named = iac_change(record.car).plan.context_digest
    (data,) = record_kept_files(record).plan_readings.values()
    assert digest(data) == named
    path = next(ref.path for ref in record.car.evidence_refs if ref.digest == named)
    (record.root / path).unlink()
    files = record_kept_files(record)
    assert files.plan_readings == {}
    assert ("change.plan.context_digest", READING_NOT_GIVEN) in [
        (problem.where, problem.message) for problem in kept_problems(record, files, {})
    ]


def test_a_changed_reading_of_the_plan_fails_verification(recorded: Path) -> None:
    unit = recorded / "units" / "root"
    record = load_record(unit)
    named = iac_change(record.car).plan.context_digest
    path = record.root / next(ref.path for ref in record.car.evidence_refs if ref.digest == named)
    path.chmod(0o600)
    path.write_bytes(path.read_bytes().replace(b"{", b"{ ", 1))
    problems = verify_record(
        load_record(unit), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).problems
    assert any(problem.where == "change.plan.context_digest" for problem in problems), problems


def test_a_record_of_another_change_has_no_reading_of_a_plan(tmp_path: Path) -> None:
    document = json.loads((VECTORS / "records" / "image" / "local_run_build.json").read_bytes())
    record = Record(CAR.model_validate(document), document, b"", tmp_path, tmp_path / "car.json", None, None)
    assert record_kept_files(record).plan_readings == {}
