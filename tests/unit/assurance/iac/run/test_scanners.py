"""The registry of IaC scanners, and how their options pair up."""

from __future__ import annotations

from pathlib import Path

import pytest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.iac.scanner_check_mapping import STAGE_INPUT_KINDS, TOOL_READS

from iltero.assurance.iac.adapters.scanners.report import ScannerReader
from iltero.assurance.iac.run.scanners import TOOLS, paired_reports, reader_at, reader_of, tools_at
from iltero.core.exceptions import UsageError


def test_every_registered_scanner_is_registered_once_under_its_own_name() -> None:
    """mypy checks that each entry satisfies ``ScannerReader``, because the registry is typed by it."""
    readers: list[ScannerReader] = list(TOOLS.values())
    assert [reader.tool for reader in readers] == list(TOOLS)
    assert sorted(TOOLS) == ["checkov", "prowler", "trivy"]


def test_each_scanner_is_paired_with_its_report_in_the_order_given() -> None:
    pairs = paired_reports(["trivy", "checkov"], [Path("t.json"), Path("c.json")])
    assert pairs == (("trivy", Path("t.json")), ("checkov", Path("c.json")))


def test_a_scanner_this_cli_has_no_adapter_for_is_a_usage_error() -> None:
    with pytest.raises(UsageError, match="The plan stage reads reports of checkov and trivy."):
        reader_of("tfsec", named_by="--scanner")


def test_two_reports_of_one_scanner_in_a_stage_are_a_usage_error() -> None:
    with pytest.raises(UsageError):
        paired_reports(["checkov", "checkov"], [Path("a.json"), Path("b.json")])


def test_every_registered_scanner_reads_the_input_the_contract_lists_for_it() -> None:
    assert {reader.input_kind for reader in TOOLS.values()} <= {"plan", "deployed_resources"}
    for tool, reader in TOOLS.items():
        assert {reader.input_kind} == TOOL_READS[tool]  # type: ignore[index]


@pytest.mark.parametrize("tool", ["checkov", "trivy"])
def test_the_runtime_stage_refuses_a_scanner_of_the_plan(tool: str) -> None:
    with pytest.raises(
        UsageError,
        match=f"--scanner {tool}: The runtime stage does not read this scanner's reports. It reads reports of prowler.",
    ):
        reader_at(tool, Stage.RUNTIME, named_by="--scanner")


def test_the_plan_stage_refuses_prowler() -> None:
    with pytest.raises(
        UsageError,
        match="--scanner prowler: The plan stage does not read this scanner's reports. "
        "It reads reports of checkov and trivy.",
    ):
        reader_at("prowler", Stage.PLAN, named_by="--scanner")


@pytest.mark.parametrize("stage", [stage for stage in Stage if stage not in STAGE_INPUT_KINDS])
@pytest.mark.parametrize("tool", sorted(TOOLS))
def test_a_stage_with_no_scanner_input_refuses_every_scanner(stage: Stage, tool: str) -> None:
    with pytest.raises(UsageError, match="It reads no scanner reports."):
        reader_at(tool, stage, named_by="--scanner")


def test_the_runtime_stage_takes_prowler_and_the_plan_stage_takes_the_scanners_of_the_plan() -> None:
    assert reader_at("prowler", Stage.RUNTIME, named_by="--scanner").tool == "prowler"
    assert [reader_at(tool, Stage.PLAN, named_by="--scanner").tool for tool in tools_at(Stage.PLAN)] == [
        "checkov",
        "trivy",
    ]


def test_an_unknown_scanner_at_the_runtime_stage_names_what_the_stage_reads() -> None:
    with pytest.raises(UsageError, match="The runtime stage reads reports of prowler."):
        reader_at("tfsec", Stage.RUNTIME, named_by="--scanner")


@pytest.mark.parametrize("named_by", ["--scanner", "--require-scanner", "the scanner"])
def test_the_paths_that_read_a_plan_still_refuse_prowler(named_by: str) -> None:
    """``reader_of`` is how the plan stage, the required-scanner option and the evidence command pick a reader."""
    with pytest.raises(UsageError, match="The plan stage does not read this scanner"):
        reader_of("prowler", named_by=named_by)


def test_a_prowler_report_cannot_be_paired_for_a_stage_that_reads_the_plan() -> None:
    with pytest.raises(UsageError, match="The plan stage does not read this scanner"):
        paired_reports(["prowler"], [Path("p.json")])
