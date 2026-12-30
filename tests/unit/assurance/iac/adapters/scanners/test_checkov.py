"""The Checkov adapter, over the real reports in ``tests/fixtures/iac/scanners``."""

from __future__ import annotations

import json

from iltero_schemas.models.iac.scanner_addresses import plan_resource_addresses
from iltero_schemas.models.iac.scanner_reports.common import Source

from iltero.assurance.iac.adapters.scanners.checkov import Checkov
from tests.conftest import FIXTURES, TERRAFORM_FIXTURES

SCANNERS = FIXTURES / "iac" / "scanners"
PLAN_ADDRESSES = plan_resource_addresses(json.loads((TERRAFORM_FIXTURES / "plan-create.json").read_bytes()))
SOURCE = Source(
    report_digest="sha256:" + "1" * 64,
    kept_plan_digest="sha256:" + "2" * 64,
    rules_digest=None,
    configuration_digest=None,
    ran_by="pipeline",
    input_kind=None,
)


def test_the_loaded_report_keeps_only_what_the_contract_reads() -> None:
    """Checkov names files by their full path and can quote the lines it checked. None of it is kept."""
    loaded = Checkov().load(SCANNERS / "checkov-terraform-plan.json", [])
    kept = json.dumps(loaded.document)
    assert loaded.tool == "checkov" and loaded.source_digest.startswith("sha256:")
    assert "file_abs_path" not in kept and "code_block" not in kept and "caller_file_path" not in kept


def test_the_results_over_the_plan_resolve_to_the_plan_s_resources() -> None:
    adapter = Checkov()
    loaded = adapter.load(SCANNERS / "checkov-terraform-plan.json", [])
    observations = adapter.read(loaded.document, PLAN_ADDRESSES, SOURCE)
    assert observations.tool == "checkov" and observations.tool_version == "3.3.8"
    assert observations.input_kinds == ["plan"]
    assert observations.results and observations.report_digest == SOURCE.report_digest
    resolved = {result.plan_address for result in observations.results if result.plan_address is not None}
    assert resolved and resolved <= set(PLAN_ADDRESSES)


def test_the_results_over_the_configuration_as_written_are_counted_and_left_out() -> None:
    """No stage reads results about the configuration as written, so they decide nothing."""
    adapter = Checkov()
    loaded = adapter.load(SCANNERS / "checkov-terraform.json", [])
    observations = adapter.read(loaded.document, PLAN_ADDRESSES, SOURCE)
    assert observations.results == [] and observations.written_configuration_results > 0
