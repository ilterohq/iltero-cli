"""The events a scanner's results give, rebuilt from the kept files of the contract's scanned record vector."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.checked_content import CheckedPlan
from iltero_schemas.models.common.event import Executor
from iltero_schemas.models.iac.scanner_check_mapping import AssertionMapping, ScannerChecks
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.scanner_check_mappings.iac.load import starter_mapping
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.assertions.loader import load_assertions
from iltero.assurance.context.subjects import named_in, resource_identity, subject_block, subject_ref
from iltero.assurance.evaluation.compile import CompiledAssertion, compile_all
from iltero.assurance.evaluation.provenance import RunProvenance
from iltero.assurance.iac.run.scanner_events import scanner_events
from iltero.assurance.iac.tool import ScannerPlan
from tests.conftest import STARTER_FILES, TERRAFORM

KEPT = Path(str(VECTORS / "scanner_evidence" / "iac" / "local_run_scanned"))
RECORD = json.loads((VECTORS / "records" / "iac" / "local_run_scanned.json").read_bytes())
TOOLS = ("checkov", "trivy")
# No scanner is required, so a scanner without a report decides nothing.
NONE_REQUIRED: frozenset[str] = frozenset()


def _run() -> RunProvenance:
    first = RECORD["events"][0]
    provenance = first["provenance"]
    return RunProvenance(
        run_id=provenance["run"]["id"],
        unit=provenance["run"]["unit"],
        activity="iac_change",
        source_commit=provenance["source_commit"],
        checked_content=CheckedPlan.model_validate(provenance["checked_content"]),
        executor=Executor.model_validate(provenance["executor"]),
        observed_at=first["observed_at"],
        served_by=provenance["served_by"],
    )


@pytest.fixture(scope="module")
def plan() -> ScannerPlan:
    return TERRAFORM.scanner_plan("sha256:" + "2" * 64, json.loads((KEPT / "plan.json").read_bytes()))


@pytest.fixture(scope="module")
def observations() -> dict[str, ScannerObservations]:
    return {
        tool: ScannerObservations.model_validate(json.loads((KEPT / f"{tool}_observations.json").read_bytes()))
        for tool in TOOLS
    }


@pytest.fixture(scope="module")
def compiled() -> dict[str, CompiledAssertion]:
    return {rule.id: rule for rule in compile_all(load_assertions(STARTER_FILES).assertions, (), ()).assertions}


def _subjects(assertion_id: str) -> dict[str, dict[str, Any]]:
    return {
        named_in(event["subject"]): event["subject"]
        for event in RECORD["events"]
        if event["assertion"]["id"] == assertion_id and event["subject"]["key"]
    }


def _key(event: dict[str, Any]) -> tuple[str, str, str]:
    return (event["assertion"]["id"], event["provenance"]["evaluator"]["engine"], json.dumps(event["subject"]))


def test_the_events_are_the_ones_the_contract_s_scanned_record_holds(
    plan: ScannerPlan, observations: dict[str, ScannerObservations], compiled: dict[str, CompiledAssertion]
) -> None:
    built = [
        event
        for mapped in starter_mapping().spec.assertion_mappings
        if mapped.assertion.id in compiled and _subjects(mapped.assertion.id)
        for event in scanner_events(
            _run(),
            Stage.PLAN,
            compiled[mapped.assertion.id],
            mapped,
            observations,
            plan,
            _subjects(mapped.assertion.id),
            NONE_REQUIRED,
            None,
        )
    ]
    recorded = [
        event
        for event in RECORD["events"]
        if event["provenance"]["evaluator"] is not None and event["provenance"]["evaluator"]["engine"] in TOOLS
    ]
    assert built and sorted(built, key=_key) == sorted(recorded, key=_key)


def test_a_scanner_whose_report_the_stage_was_not_given_decides_nothing(
    plan: ScannerPlan, observations: dict[str, ScannerObservations], compiled: dict[str, CompiledAssertion]
) -> None:
    mapped = next(
        b for b in starter_mapping().spec.assertion_mappings if b.assertion.id == "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"
    )
    subjects = _subjects(mapped.assertion.id)
    assert (
        scanner_events(
            _run(),
            Stage.PLAN,
            compiled[mapped.assertion.id],
            mapped,
            {},
            plan,
            subjects,
            NONE_REQUIRED,
            None,
        )
        == []
    )


def test_a_scanner_bound_at_another_stage_decides_nothing_here(
    plan: ScannerPlan, observations: dict[str, ScannerObservations], compiled: dict[str, CompiledAssertion]
) -> None:
    mapped = next(
        b for b in starter_mapping().spec.assertion_mappings if b.assertion.id == "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"
    )
    subjects = _subjects(mapped.assertion.id)
    rule = compiled[mapped.assertion.id]
    assert (
        scanner_events(_run(), Stage.POST_VERIFY, rule, mapped, observations, plan, subjects, NONE_REQUIRED, None) == []
    )


def test_a_required_scanner_that_gave_no_report_leaves_each_subject_a_gap(
    plan: ScannerPlan, compiled: dict[str, CompiledAssertion]
) -> None:
    """Its evaluation names the scanner with no version and no report, and every bound check as undecided."""
    mapped = next(
        b for b in starter_mapping().spec.assertion_mappings if b.assertion.id == "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"
    )
    subjects = _subjects(mapped.assertion.id)
    rule = compiled[mapped.assertion.id]
    events = scanner_events(_run(), Stage.PLAN, rule, mapped, {}, plan, subjects, frozenset({"trivy"}), None)
    trivy = next(evaluator for evaluator in mapped.scanner_checks if evaluator.tool == "trivy")
    assert events and len(events) == len(subjects)
    for event in events:
        assert (event["evaluation"]["status"], event["evaluation"]["status_reason"]) == (
            "not_evaluated",
            "scanner_not_run",
        )
        ran = event["provenance"]["evaluator"]
        assert (ran["engine"], ran["version"], event["provenance"]["input_digest"]) == ("trivy", None, None)
        assert ran["undecided_rule_ids"] == list(trivy.rule_ids) and ran["result_addresses"] == []
        assert event["provenance"]["scanner_checks"] == {"digest": mapped.scanner_checks_digest(trivy)}


VERDICT_CASES: list[dict[str, Any]] = json.loads(
    (Path(str(VECTORS)) / "scanner_verdicts" / "iac" / "cases.json").read_text(encoding="utf-8")
)
# The starter assertion about a security group, the kind of resource every scanner verdict case is about.
OPEN_PORTS = "ILT.IAC.RESOURCE.AWS.EC2.NO_OPEN_SSH_OR_RDP"


@pytest.mark.parametrize("case", VERDICT_CASES, ids=lambda case: case["name"])
def test_each_scanner_verdict_vector_gives_the_event_the_contract_expects(
    case: dict[str, Any], compiled: dict[str, CompiledAssertion]
) -> None:
    """The CLI's own path from a scanner's observations to an event: the contract checks the event it builds, so a
    reason that says the scanner decided nothing is refused unless the event shows that too."""
    observed = ScannerObservations.model_validate(
        json.loads((Path(str(VECTORS)) / "scanner_observations" / "iac" / case["observations"]).read_bytes())
    )
    cited = next(m for m in starter_mapping().spec.assertion_mappings if m.assertion.id == OPEN_PORTS).assertion
    mapped = AssertionMapping(assertion=cited, scanner_checks=[ScannerChecks.model_validate(case["scanner_checks"])])
    identities = [resource_identity(TERRAFORM.subject_scheme, case["subject"], unit="root")]
    subject = subject_block(subject_ref(TargetKind.RESOURCE, identities), identities)
    plan = ScannerPlan(
        observed.kept_plan_digest or "sha256:" + "2" * 64,
        [case["subject"]],
        case["configures"],
        case["unknown_paths"],
    )
    (event,) = scanner_events(
        _run(), Stage.PLAN, compiled[OPEN_PORTS], mapped, {observed.tool: observed}, plan,
        {case["subject"]: subject}, NONE_REQUIRED, None,
    )  # fmt: skip
    assert (event["evaluation"]["status"], event["evaluation"]["status_reason"]) == (
        case["status"],
        case["status_reason"],
    )
