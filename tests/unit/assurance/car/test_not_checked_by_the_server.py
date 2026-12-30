"""A record the server received and did not check is refused as a record its run statement does not accept."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_reports import run_statement_case, vector_reader_signing_keys_file
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys

from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.report.collect import build_report
from iltero.assurance.car.verified import VerifyReport, verify_record
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.unit.assurance.car.conftest import sample_record_folder

CASE = "iac/statement_listing_the_record_as_not_checked"
REPORT = "verification_report_record_the_server_received_and_did_not_check.json"


@pytest.fixture(autouse=True)
def _vector_trust(monkeypatch: pytest.MonkeyPatch) -> None:
    trusted = vector_reader_signing_keys_file(run_statement_vector_keys())
    trust_keys(monkeypatch, trusted.keys)


def _verified(tmp_path: Path) -> tuple[Record, VerifyReport]:
    case = run_statement_case(CASE)
    path = sample_record_folder(case["record"], tmp_path)
    envelope = json.dumps(case["envelope"]).encode("utf-8")
    return load_record(path), verify_record(
        load_record(path), signing_keys_source(), envelope, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )


def test_a_record_the_statement_lists_as_not_checked_is_self_attested_and_exits_nine(tmp_path: Path) -> None:
    _, report = _verified(tmp_path)
    level = report.verification.trust_level
    assert (level.level, level.reason) == ("self_attested", "not_checked_by_the_server")
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    assert report.statement_refusal is not None


def test_the_report_of_a_record_the_server_did_not_check_is_the_contract_s(tmp_path: Path) -> None:
    _, report = _verified(tmp_path)
    expected = json.loads((Path(str(VECTORS)) / "reports" / "iac" / REPORT).read_text(encoding="utf-8"))
    found = report.verification.model_dump(mode="json", by_alias=True)
    assert {key: value for key, value in found.items() if key != "metadata"} == {
        key: value for key, value in expected.items() if key != "metadata"
    }


def test_the_report_of_a_record_the_server_did_not_check_gives_the_statement_s_own_sentence(tmp_path: Path) -> None:
    record, report = _verified(tmp_path)
    built = build_report(record, report, list_names=False)
    assert built.failed_because == (report.statement_refusal,)
    assert report.statement_refusal is not None and "does not hold" not in report.statement_refusal
