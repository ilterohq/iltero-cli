"""The unresolved resources and the coverage of a local runtime check."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from iltero_schemas.change_types import IAC_RUNTIME_CHECK
from iltero_schemas.models.common.coverage_gaps import NO_APPLIED_IDENTITIES_FOR_THE_UNIT
from iltero_schemas.models.iac.unresolved_resources import EMPTY_READING_DIGEST, UnresolvedResources

from iltero.assurance.car.coverage import NO_SCANNER_REQUIREMENTS, counted
from iltero.assurance.iac.run.kept_scans import Redaction
from iltero.assurance.iac.runtime.check import coverage as coverage_module
from iltero.assurance.iac.runtime.check.coverage import local_runtime_coverage
from iltero.assurance.iac.runtime.check.events import local_runtime_run
from iltero.assurance.iac.runtime.check.unresolved import (
    UNRESOLVED_RESOURCES_FILE,
    keep_unresolved_resources,
    unresolved_resources_of,
)
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.core.exceptions import EvaluatorError
from tests.unit.assurance.iac.runtime.check.local_samples import (
    ACCOUNT,
    ALL_SAMPLES,
    EMPTY,
    FULL,
    RAW_REPORT,
    compiled_rds,
    files_at,
    provenance_for,
    reading_of,
    sample,
    sample_run_id,
)

UNRESOLVED_PATH = "units/database/runtime/unresolved-resources.json"


@pytest.mark.parametrize("name", ALL_SAMPLES)
@pytest.mark.usefixtures("written_as_the_samples")
def test_the_unresolved_resources_are_byte_for_byte_the_contract_s(tmp_path: Path, name: str) -> None:
    record, texts = sample(name)
    reading = reading_of(tmp_path, name)
    entry = keep_unresolved_resources(files_at(tmp_path), reading, sample_run_id(reading))
    assert (tmp_path / "out" / entry.path).read_bytes() == texts[UNRESOLVED_PATH].encode()
    assert entry.as_dict() == next(ref for ref in record["evidence_refs"] if ref["path"] == UNRESOLVED_PATH)
    assert entry.digest == record["change"]["unresolved_resources_digest"]
    assert entry.path.endswith(f"runtime/{UNRESOLVED_RESOURCES_FILE}")


def test_every_resource_resolves_to_no_unit_because_no_applied_identities_were_served(tmp_path: Path) -> None:
    reading = reading_of(tmp_path, FULL)
    document = unresolved_resources_of(reading, sample_run_id(reading))
    assert [each.identity.value for each in document.resources] == list(reading.resource_names)
    assert {each.resolution.reason for each in document.resources} == {"no_applied_identities_served"}
    assert UnresolvedResources.model_validate(document.model_dump(mode="json", by_alias=True)) == document


def test_an_empty_reading_names_no_time_and_no_resource(tmp_path: Path) -> None:
    reading = reading_of(tmp_path, EMPTY)
    document = unresolved_resources_of(reading, sample_run_id(reading))
    assert (document.read_at, document.reading_digest, document.resources) == (None, EMPTY_READING_DIGEST, [])


def test_a_hidden_account_leaves_no_resource_in_the_document_or_the_file(tmp_path: Path) -> None:
    hiding = Redaction(policy_from_config(None), (ACCOUNT,), TOOL_RUN_DIGESTS)
    reading = reading_of(tmp_path, FULL, redaction=hiding)
    assert ACCOUNT in json.dumps(RAW_REPORT)
    entry = keep_unresolved_resources(files_at(tmp_path), reading, sample_run_id(reading))
    data = (tmp_path / "out" / entry.path).read_bytes()
    assert ACCOUNT.encode() not in data
    assert json.loads(data)["resources"] == []
    assert json.loads(data)["reading_digest"] == reading.report_digest


@pytest.mark.parametrize("name", ALL_SAMPLES)
def test_the_coverage_is_the_contract_s(tmp_path: Path, name: str) -> None:
    record, _ = sample(name)
    reading = reading_of(tmp_path, name)
    run = local_runtime_run(compiled_rds(), reading, provenance_for(reading))
    coverage = local_runtime_coverage(IAC_RUNTIME_CHECK, reading.report_digest, compiled_rds(), run, "project_files")
    assert coverage == record["stages"]["runtime"]["coverage"]


def test_a_local_run_lists_no_gap_for_the_missing_identities_document(tmp_path: Path) -> None:
    reading = reading_of(tmp_path, FULL)
    run = local_runtime_run(compiled_rds(), reading, provenance_for(reading))
    coverage = local_runtime_coverage(IAC_RUNTIME_CHECK, reading.report_digest, compiled_rds(), run, "project_files")
    assert [gap["kind"] for gap in coverage["gaps"]] == ["subject_unresolved"]
    assert NO_APPLIED_IDENTITIES_FOR_THE_UNIT not in json.dumps(coverage)
    assert coverage["subjects_in_scope"]["value"] == 0


def test_the_gaps_come_in_the_contract_s_order(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    reading = reading_of(tmp_path, FULL)
    run = local_runtime_run(compiled_rds(), reading, provenance_for(reading))
    fields, gaps, evaluated = counted(
        compiled_rds(), run, "project_files", scanner_requirements=NO_SCANNER_REQUIREMENTS, excepted_failures=()
    )
    later = {"kind": "evaluator_did_not_decide", "engine": "opa", "reason": "evaluator_unavailable", "count": 1}
    monkeypatch.setattr(coverage_module, "counted", lambda *_a, **_k: (fields, [later, *gaps], evaluated))
    coverage = local_runtime_coverage(IAC_RUNTIME_CHECK, reading.report_digest, compiled_rds(), run, "project_files")
    assert [gap["kind"] for gap in coverage["gaps"]] == ["subject_unresolved", "evaluator_did_not_decide"]


def test_a_malformed_run_id_is_a_defect_of_the_cli_not_of_the_report(tmp_path: Path) -> None:
    reading = reading_of(tmp_path, FULL)
    with pytest.raises(EvaluatorError, match="does not meet the contract") as raised:
        unresolved_resources_of(reading, "not-a-run-id")
    assert "report" not in str(raised.value).lower().replace("unresolved resources", "")
