"""The Trivy adapter, over the real report in ``tests/fixtures/iac/scanners``."""

from __future__ import annotations

import json
from pathlib import Path

from iltero_schemas.models.iac.scanner_addresses import plan_resource_addresses
from iltero_schemas.models.iac.scanner_reports.common import Source

from iltero.assurance.iac.adapters.scanners.trivy import Trivy
from tests.conftest import FIXTURES, TERRAFORM_FIXTURES

REPORT = FIXTURES / "iac" / "scanners" / "trivy-config.json"
PLAN_ADDRESSES = plan_resource_addresses(json.loads((TERRAFORM_FIXTURES / "plan-create.json").read_bytes()))
SOURCE = Source(
    report_digest="sha256:" + "1" * 64,
    kept_plan_digest="sha256:" + "2" * 64,
    rules_digest=None,
    configuration_digest=None,
    ran_by="pipeline",
    input_kind=None,
)


def test_the_loaded_report_keeps_only_what_the_contract_reads(tmp_path: Path) -> None:
    """Trivy quotes the lines it checked, names the files it read, and can list secrets. None of it is kept."""
    document = json.loads(REPORT.read_bytes())
    document["Results"][0]["Secrets"] = [{"RuleID": "aws-access-key-id", "Match": "AKIA****"}]
    report = tmp_path / "trivy.json"
    report.write_text(json.dumps(document), encoding="utf-8")
    loaded = Trivy().load(report, [])
    kept = json.dumps(loaded.document)
    assert '"Code"' not in kept and '"Secrets"' not in kept and '"Target"' not in kept
    assert loaded.source_digest.startswith("sha256:")


def test_a_report_of_the_configuration_as_written_decides_nothing_about_the_plan() -> None:
    adapter = Trivy()
    loaded = adapter.load(REPORT, [])
    observations = adapter.read(loaded.document, PLAN_ADDRESSES, SOURCE)
    assert observations.tool == "trivy" and observations.tool_version == "0.72.0"
    assert observations.results == [] and observations.written_configuration_results > 0


def test_the_loaded_report_does_not_print_its_content(tmp_path: Path) -> None:
    assert "Results" not in repr(Trivy().load(REPORT, []))
