"""A run statement may list an image record as refused for its kept scanner files: an image build's at plan, and an
image deployment's at pre-deploy. ``record verify`` says the server refused it and fails."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import digest
from iltero_schemas.models.common.run_statement import RunStatement
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.unit.assurance.car.audit_package.packages import signed_run_statement, throwaway_keys
from tests.unit.assurance.car.conftest import sample_record_folder


def _refusing(name: str, stage: str, reason: str, record: bytes) -> bytes:
    """The vector statement ``name``, signed again, with ``record`` listed as refused at ``stage`` for ``reason`` in
    place of the records it accepted there."""
    envelope = json.loads((Path(str(VECTORS)) / "run_statements" / name).read_bytes())
    document: dict[str, Any] = json.loads(base64.b64decode(envelope["payload"]))
    (unit,) = document["predicate"]["units"]
    stages = unit["stages"]
    (listed,) = [entry for entry in stages if entry["stage"] == stage]
    # The record is the run's only upload, so the run lists no stage and names nobody who started it.
    document["predicate"]["units"] = [{**unit, "stages": []}]
    document["predicate"]["run"]["run_started_by"] = None
    document["predicate"]["gaps"]["refused_records"] = [
        {
            "unit": unit["unit"],
            "stage": stage,
            "digest": digest(record),
            "reason": reason,
            "contract_version": listed["accepted_records"][0]["contract_version"],
        }
    ]
    document["predicate"]["gaps"]["stages_never_accepted"] = [
        {"unit": unit["unit"], "stage": entry["stage"]} for entry in stages
    ]
    document["subject"] = []
    return signed_run_statement(RunStatement.model_validate(document))


@pytest.mark.parametrize(
    ("name", "stage", "reason"),
    [
        ("image/tracked_run_build.json", "plan", "kept_file_holds_a_hidden_value"),
        ("image/tracked_run_deploy_rolled_out.json", "pre_deploy", "server_could_not_check_kept_files"),
    ],
    ids=["image build", "image deploy"],
)
def test_a_refused_image_record_is_said_to_be_refused(
    name: str, stage: str, reason: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_keys(monkeypatch, throwaway_keys())
    record = load_record(sample_record_folder(name, tmp_path))
    statement = _refusing(name, stage, reason, record.source.read_bytes())
    report = verify_record(
        record, signing_keys_source(), statement, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert report.verification.trust_level.reason == "refused_by_server"
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    claims = {claim.key: claim.value for claim in report.claims}
    assert "the run statement says the server refused this record" in claims["trust_level"]
    assert claims["run_statement"].startswith("DOES NOT HOLD")
