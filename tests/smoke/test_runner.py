"""The runner over real plans under the real pinned binary: every verdict, nothing dropped, the record whole."""

from __future__ import annotations

from collections import Counter
from functools import partial
from pathlib import Path

import pytest
from iltero_schemas.change_types import IAC_CHANGE, evaluates_assertion
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.event import AssuranceEvent, Executor

from iltero.assurance.assertions.loader import load_assertions
from iltero.assurance.bundle.build import EvaluatorBundle, build_local_bundle
from iltero.assurance.context.builder import PlanEnvelope, plan_contexts, plan_envelope
from iltero.assurance.context.subjects import named_in
from iltero.assurance.evaluation.compile import CompiledSet, compile_all
from iltero.assurance.evaluation.evaluator import OpaAssertionEvaluator, Sandbox
from iltero.assurance.evaluation.opa_binary import OpaBinary
from iltero.assurance.evaluation.provenance import RunProvenance
from iltero.assurance.evaluation.runner import StageRun, evaluate_stage
from iltero.assurance.events.sink import write_events
from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.context.plan import plan_facts
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from tests.conftest import STARTER_FILES, TERRAFORM
from tests.golden.iac.refresh import COMMIT, FIXTURES, REFERENCE_TIME, RUN, SCOPE, SOURCE, UNIT
from tests.smoke.conftest import SCANNER_ONLY, hand_written_module, requires_opa, with_only

pytestmark = requires_opa
# What each fixture's resources deserve from the shipped plan-stage assertions.
EXPECTED: dict[str, dict[tuple[str, str | None], str]] = {
    "plan-create": {
        ("ILT.IAC.RESOURCE.AWS.CLOUDTRAIL.ALL_REGIONS", None): "not_applicable",
        ("ILT.IAC.RESOURCE.AWS.CLOUDTRAIL.LOG_VALIDATION", None): "not_applicable",
        ("ILT.IAC.RESOURCE.AWS.CONFIG.RECORDER_ENABLED", None): "not_applicable",
        ("ILT.IAC.RESOURCE.AWS.CONFIG.GLOBAL_RESOURCES_RECORDED", None): "not_applicable",
        ("ILT.IAC.RESOURCE.AWS.EC2.NO_OPEN_SSH_OR_RDP", "aws_security_group.db"): "pass",
        ("ILT.IAC.RESOURCE.AWS.IAM.NO_FULL_ADMIN_POLICY", None): "not_applicable",
        ("ILT.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS", "aws_db_instance.payments"): "fail",
        ("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC", "aws_db_instance.payments"): "pass",
        ("ILT.IAC.RESOURCE.AWS.RDS.PRODUCTION_INSTANCE_CLASS", "aws_db_instance.payments"): "fail",
        ("ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED", "aws_db_instance.payments"): "pass",
        ("ILT.IAC.RESOURCE.AWS.S3.KMS_ENCRYPTED", "aws_s3_bucket.logs"): "unknown",
        ("ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED", "aws_s3_bucket.logs"): "fail",
    },
    "plan-move": {
        ("ILT.IAC.RESOURCE.AWS.CLOUDTRAIL.ALL_REGIONS", None): "not_applicable",
        ("ILT.IAC.RESOURCE.AWS.CLOUDTRAIL.LOG_VALIDATION", None): "not_applicable",
        ("ILT.IAC.RESOURCE.AWS.CONFIG.RECORDER_ENABLED", None): "not_applicable",
        ("ILT.IAC.RESOURCE.AWS.CONFIG.GLOBAL_RESOURCES_RECORDED", None): "not_applicable",
        ("ILT.IAC.RESOURCE.AWS.EC2.NO_OPEN_SSH_OR_RDP", None): "not_applicable",
        ("ILT.IAC.RESOURCE.AWS.IAM.NO_FULL_ADMIN_POLICY", None): "not_applicable",
        ("ILT.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS", None): "not_applicable",
        ("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC", None): "not_applicable",
        ("ILT.IAC.RESOURCE.AWS.RDS.PRODUCTION_INSTANCE_CLASS", None): "not_applicable",
        ("ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED", None): "not_applicable",
        ("ILT.IAC.RESOURCE.AWS.S3.KMS_ENCRYPTED", None): "not_applicable",
        ("ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED", None): "not_applicable",
    },
    "plan-shapes": {
        ("ILT.IAC.RESOURCE.AWS.CLOUDTRAIL.ALL_REGIONS", None): "not_applicable",
        ("ILT.IAC.RESOURCE.AWS.CLOUDTRAIL.LOG_VALIDATION", None): "not_applicable",
        ("ILT.IAC.RESOURCE.AWS.CONFIG.RECORDER_ENABLED", None): "not_applicable",
        ("ILT.IAC.RESOURCE.AWS.CONFIG.GLOBAL_RESOURCES_RECORDED", None): "not_applicable",
        ("ILT.IAC.RESOURCE.AWS.EC2.NO_OPEN_SSH_OR_RDP", "aws_security_group.sg"): "pass",
        ("ILT.IAC.RESOURCE.AWS.EC2.NO_OPEN_SSH_OR_RDP", "aws_security_group.sg2"): "pass",
        ("ILT.IAC.RESOURCE.AWS.EC2.NO_OPEN_SSH_OR_RDP", "aws_security_group_rule.r"): "pass",
        ("ILT.IAC.RESOURCE.AWS.IAM.NO_FULL_ADMIN_POLICY", None): "not_applicable",
        ("ILT.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS", "aws_db_instance.w"): "unknown",
        ("ILT.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS", "aws_db_instance.w2"): "unknown",
        ("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC", "aws_db_instance.w"): "pass",
        ("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC", "aws_db_instance.w2"): "pass",
        ("ILT.IAC.RESOURCE.AWS.RDS.PRODUCTION_INSTANCE_CLASS", "aws_db_instance.w"): "fail",
        ("ILT.IAC.RESOURCE.AWS.RDS.PRODUCTION_INSTANCE_CLASS", "aws_db_instance.w2"): "fail",
        ("ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED", "aws_db_instance.w"): "fail",
        ("ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED", "aws_db_instance.w2"): "fail",
        ("ILT.IAC.RESOURCE.AWS.S3.KMS_ENCRYPTED", "aws_s3_bucket.b"): "unknown",
        ("ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED", "aws_s3_bucket.b"): "fail",
    },
}
REDACTED_ASSERTION = """apiVersion: iltero.com/v1
kind: TechnicalAssertion
metadata:
  id: T.IAC.RESOURCE.AWS.RDS.PASSWORD
  version: "1.0.0"
  title: A rule that reaches a hidden value
spec:
  change_type: iac_change
  stage: plan
  target: {kind: resource, resources: [{tool: terraform, provider: aws, resource_types: [aws_db_instance]}]}
  assert: {path: resource.after.password, equal: fixture}
"""


@pytest.fixture(scope="module")
def compiled() -> CompiledSet:
    loaded = load_assertions(STARTER_FILES).assertions
    return compile_all(
        [a for a in loaded if Stage.PLAN in a.assertion.stages and evaluates_assertion(IAC_CHANGE.name, a.assertion)],
        (),
        (),
    )


@pytest.fixture(scope="module")
def state(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("state")


@pytest.fixture(scope="module")
def shipped(compiled: CompiledSet, binary: OpaBinary, state: Path) -> EvaluatorBundle:
    """The shipped plan-stage assertions, built once."""
    return build_local_bundle(compiled, binary, work_dir=state / "shipped", base=state)


@pytest.fixture(scope="module")
def evaluator(binary: OpaBinary, state: Path) -> OpaAssertionEvaluator:
    sandbox = Sandbox(timeout_seconds=30.0, memory_bytes=512 * 1024 * 1024)
    return OpaAssertionEvaluator(binary, sandbox, work_dir=state / "eval", base=state)


def _envelope(name: str) -> PlanEnvelope:
    facts = plan_facts(
        load_plan(FIXTURES / "iac" / "terraform" / f"{name}.json"),
        TERRAFORM,
        policy_from_config(None),
        digests=TOOL_RUN_DIGESTS,
        saved_plan=None,
    )
    return plan_envelope(facts, run=RUN, reference_time=REFERENCE_TIME, scope=SCOPE, source=SOURCE, unit=UNIT, rules=())


def _provenance(envelope: PlanEnvelope) -> RunProvenance:
    return RunProvenance(
        run_id="smoke-run",
        unit="root",
        activity=IAC_CHANGE.name,
        source_commit=COMMIT,
        checked_content=envelope.facts.digest.checked(),
        executor=Executor(type="human", provider="local", ci_run_id=None),
        observed_at="2026-09-21T12:00:00.000Z",
        served_by=None,
    )


def _run(
    compiled: CompiledSet, bundle: EvaluatorBundle, binary: OpaBinary, evaluator: OpaAssertionEvaluator, name: str
) -> StageRun:
    envelope = _envelope(name)
    return evaluate_stage(
        Stage.PLAN,
        compiled,
        bundle,
        binary,
        evaluator,
        partial(plan_contexts, envelope=envelope),
        _provenance(envelope),
        extra=None,
        settling=None,
    )


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_every_shipped_assertion_gets_its_verdict_on_every_subject_and_the_counts_add_up(
    compiled: CompiledSet, shipped: EvaluatorBundle, binary: OpaBinary, evaluator: OpaAssertionEvaluator, name: str
) -> None:
    result = _run(compiled, shipped, binary, evaluator, name)
    verdicts = {(e["assertion"]["id"], named_in(e["subject"])): e["evaluation"]["status"] for e in result.events}
    assert verdicts == EXPECTED[name]
    assert result.status_counts == Counter(EXPECTED[name].values())
    assert sum(result.status_counts.values()) == result.expected_events == len(result.events)
    for event in result.events:
        AssuranceEvent.model_validate(event)
        evaluator_named = event["provenance"]["evaluator"]
        if event["assertion"]["id"] in SCANNER_ONLY:
            # No evaluator runs a rule only scanners decide, so its event names none.
            assert evaluator_named is None
        else:
            assert evaluator_named["digest"] == f"sha256:{binary.sha256}"


def test_a_rule_that_reaches_a_hidden_value_is_unknown_because_it_was_redacted(
    binary: OpaBinary, evaluator: OpaAssertionEvaluator, state: Path, tmp_path: Path
) -> None:
    (tmp_path / "hidden.yaml").write_text(REDACTED_ASSERTION, encoding="utf-8")
    compiled = compile_all(load_assertions([tmp_path]).assertions, (), ())
    bundle = build_local_bundle(compiled, binary, work_dir=state / "hidden", base=state)
    result = _run(compiled, bundle, binary, evaluator, "plan-create")
    (event,) = result.events
    assert event["evaluation"]["status"] == "unknown"
    assert event["evaluation"]["status_reason"] == "redacted"
    assert event["evaluation"]["observations"]["unknown"] == {"path": "resource.after.password", "reason": "redacted"}
    assert "fixture" not in event["evaluation"]["policy_reason"]


def test_a_policy_claiming_a_runner_only_status_is_an_error_not_a_verdict(
    compiled: CompiledSet, binary: OpaBinary, evaluator: OpaAssertionEvaluator, state: Path
) -> None:
    # This rule has a condition of its own. A rule that only scanners decide never runs a module.
    assertion_id = "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"
    module = hand_written_module(
        assertion_id,
        'evaluate := [{"subject": input.subject, "status": "not_evaluated", "reason": "skipped", "observations": {}}]',
    )
    only = with_only(compiled, module)
    bundle = build_local_bundle(only, binary, work_dir=state / "runner-only", base=state)
    result = _run(only, bundle, binary, evaluator, "plan-create")
    (event,) = result.events
    assert event["evaluation"]["status"] == "error"
    assert event["evaluation"]["status_reason"] == "output_contract_violation"
    assert result.status_counts == {"error": 1}


def test_the_events_file_holds_every_event_of_the_run(
    compiled: CompiledSet, shipped: EvaluatorBundle, binary: OpaBinary, evaluator: OpaAssertionEvaluator, tmp_path: Path
) -> None:
    result = _run(compiled, shipped, binary, evaluator, "plan-create")
    written = write_events(tmp_path / "out", result.events)
    assert written.count == len(EXPECTED["plan-create"]) and written.path.exists()
