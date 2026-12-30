"""The post-deploy input: the deployment, beside the plan the record checked, checked against the contract."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.assertions import APPLIED_PLAN_MATCHES_ID
from iltero_schemas.canonical import digest_of
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.event import Executor
from iltero_schemas.models.iac.deployment import Deployment
from iltero_schemas.opa import PolicyAnswer
from iltero_schemas.redaction.common.apply import Redacted, redacted_marker

from iltero.assurance.car.coverage import unit_coverage
from iltero.assurance.context.builder import plan_envelope
from iltero.assurance.context.subjects import subject_ref, unit_subject_identity
from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.evaluation.provenance import RunProvenance
from iltero.assurance.evaluation.runner import evaluate_stage, unevaluated
from iltero.assurance.iac.adapters.terraform.apply import load_apply_log
from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.adapters.terraform.state import load_state
from iltero.assurance.iac.context.deployment import DeploymentEnvelope, deployment_block, deployment_contexts
from iltero.assurance.iac.context.plan import PlanFacts, plan_facts
from iltero.assurance.iac.readings import PlanReading
from iltero.assurance.iac.run.retained import retained_plan
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.assurance.run.layout import CAR_FILE, OutLayout
from iltero.assurance.run.rules import load_rules
from iltero.core.exceptions import InvalidInputError
from tests.conftest import TERRAFORM, TERRAFORM_FIXTURES
from tests.golden.iac.refresh import COMMIT, REFERENCE_TIME, RUN, SCOPE, SOURCE, UNIT
from tests.plan_digests import tool_run_deployment, tool_run_plan_digest
from tests.unit.assurance.evaluation.test_runner import BINARY, BUNDLE, FakeEvaluator

APPLY = TERRAFORM_FIXTURES / "apply"
POLICY = policy_from_config(None)


def _read(name: str) -> tuple[PlanReading, PlanFacts, Any]:
    """The applied plan as read and as redacted, and what the apply did."""
    outcome = load_plan(APPLY / f"{name}.plan.json")
    reading = tool_run_deployment(
        outcome, load_apply_log(APPLY / f"{name}.apply.ndjson"), load_state(APPLY / f"{name}.state.json")
    )
    return outcome, plan_facts(outcome, TERRAFORM, POLICY, digests=TOOL_RUN_DIGESTS, saved_plan=None), reading.apply


def _hiding(facts: PlanFacts, address: str, field: tuple[str, ...]) -> PlanFacts:
    """The redacted plan with the value at ``field`` of the resource at ``address`` hidden, as redaction marks it."""
    tree = json.loads(json.dumps(facts.tree))
    holder = next(r for r in tree["resources"] if r["address"] == address)
    for key in field[:-1]:
        holder = holder[key]
    holder[field[-1]] = redacted_marker("policy_path", holder[field[-1]])
    return dataclasses.replace(facts, observation=Redacted(tree, facts.observation.report))


@pytest.fixture
def evaluated(recorded: Path) -> CAR:
    return CAR.model_validate(json.loads((recorded / "units" / "root" / CAR_FILE).read_bytes()))


@pytest.fixture
def envelope(recorded: Path, evaluated: CAR) -> DeploymentEnvelope:
    """The deployment of the ``change`` apply, beside the plan the recorded run evaluated."""
    plan = retained_plan(OutLayout(recorded, "root"), evaluated)
    shared = plan_envelope(
        plan, run=RUN, reference_time=REFERENCE_TIME, scope=SCOPE, source=SOURCE, unit=UNIT, rules=()
    )
    outcome, facts, apply = _read("change")
    return DeploymentEnvelope(shared, deployment_block(facts, outcome, apply, POLICY)[0])


def _binding() -> CompiledSet:
    return load_rules([], [], activity=IAC_CHANGE, stage=Stage.POST_DEPLOY, read=None).compiled


def _provenance(evaluated: CAR) -> RunProvenance:
    """What every post-deploy event of the record says produced it: it names the plan the record checked."""
    plan = tool_run_plan_digest(load_plan(APPLY / "change.plan.json"))
    return RunProvenance(
        run_id="run-1",
        unit="root",
        activity=IAC_CHANGE.name,
        source_commit=COMMIT,
        checked_content=dataclasses.replace(
            plan, value=evaluated.change.plan.digest, version=evaluated.change.plan.digest_version
        ).checked(),
        executor=Executor(type="human", provider="local", ci_run_id=None),
        observed_at="2026-09-21T12:00:00.000Z",
        served_by=None,
    )


def test_the_deployment_digest_is_the_one_the_record_checks() -> None:
    outcome, facts, apply = _read("change")
    deployment, report = deployment_block(facts, outcome, apply, POLICY)
    assert report.redacted == [] and report.subject["kind"] == "deployment"
    assert deployment.plan.digest == facts.digest.value and deployment.superseded_by is None
    assert deployment.apply == apply
    as_recorded = Deployment.model_validate(deployment.model_dump(mode="json"))
    assert digest_of(as_recorded.model_dump(mode="json")) == digest_of(deployment.model_dump(mode="json"))


@pytest.mark.parametrize(
    ("name", "address", "field"),
    [
        ("create", "local_file.manifest", ("address",)),
        ("change", "random_id.new_name", ("tool_data", "previous_address")),
        # The apply names this address only in Terraform's own part, for the old copy it deleted.
        ("deposed-lone", "terraform_data.server", ("address",)),
    ],
    ids=["an address", "the address before a rename", "the address of a deposed object only"],
)
def test_an_address_the_policy_hides_is_refused(name: str, address: str, field: tuple[str, ...]) -> None:
    outcome, facts, apply = _read(name)
    with pytest.raises(InvalidInputError, match="whose address the redaction policy hides"):
        deployment_block(_hiding(facts, address, field), outcome, apply, POLICY)


def test_a_value_redaction_would_hide_is_refused() -> None:
    outcome, facts, apply = _read("create")
    sensitive = dataclasses.replace(outcome, sensitive_values=("local_file.manifest",))
    with pytest.raises(InvalidInputError, match="names something that the redaction policy hides"):
        deployment_block(facts, sensitive, apply, POLICY)


def test_what_the_log_lost_reaches_the_record_as_the_unknown_marker(tmp_path: Path) -> None:
    lines = (APPLY / "errored.apply.ndjson").read_text(encoding="utf-8").splitlines(keepends=True)
    mark = '"@module":"terraform.ui"'
    # The planned create of terraform_data.after_unwritable, cut short: nothing else names it.
    lines[3] = lines[3][: lines[3].index(mark) + len(mark)] + "\n"
    (tmp_path / "apply.ndjson").write_text("".join(lines), encoding="utf-8")
    outcome = load_plan(APPLY / "errored.plan.json")
    reading = tool_run_deployment(
        outcome, load_apply_log(tmp_path / "apply.ndjson"), load_state(APPLY / "errored.state.json")
    )
    facts = plan_facts(outcome, TERRAFORM, POLICY, digests=TOOL_RUN_DIGESTS, saved_plan=None)
    document = deployment_block(facts, outcome, reading.apply, POLICY)[0].model_dump(mode="json", by_alias=True)
    marker = {"__unknown": True, "reason": "deployment_log_incomplete"}
    # The log still ends with Terraform's error, so its summary is null, not unknown.
    assert document["apply"]["tool_data"]["summary"] is None
    assert marker in [change["outcome"] for change in document["apply"]["changes"]]


def test_the_one_input_is_about_the_deployment_and_carries_the_evaluated_plan(envelope: DeploymentEnvelope) -> None:
    (assertion,) = _binding().assertions
    (context,) = deployment_contexts(assertion, envelope)
    document = AssuranceContext.model_validate(context.document)
    assert document.evaluation.stage == Stage.POST_DEPLOY.value
    assert (
        document.subject is not None
        and document.subject.kind == "deployment"
        and document.subject.identities[0].value == "root"
    )
    assert document.plan is not None and document.plan.digest == envelope.plan.facts.digests()["digest"]
    assert document.deployment == envelope.deployment and document.deployment.plan.digest != document.plan.digest


def test_a_plan_stage_assertion_has_no_deployment_input(envelope: DeploymentEnvelope) -> None:
    wrong = dataclasses.replace(_binding().assertions[0], stages=(Stage.PLAN,))
    with pytest.raises(ValueError, match="not a post-deploy deployment assertion"):
        deployment_contexts(wrong, envelope)


def _fail(unit: str) -> PolicyAnswer:
    subject = {"kind": "deployment", "key": subject_ref(TargetKind.DEPLOYMENT, [unit_subject_identity(unit)]).key}
    observations = {"subject": subject, "when": None, "unknown": None, "predicates": []}
    return PolicyAnswer(subject, "fail", "assert: false", observations)


def test_a_failed_binding_check_says_another_plan_was_applied(envelope: DeploymentEnvelope, evaluated: CAR) -> None:
    run = evaluate_stage(
        Stage.POST_DEPLOY,
        _binding(),
        BUNDLE,
        BINARY,
        FakeEvaluator({APPLIED_PLAN_MATCHES_ID: [_fail("root")]}, {}),
        lambda assertion: deployment_contexts(assertion, envelope),
        _provenance(evaluated),
        extra=None,
        settling=None,
    )
    (event,) = run.events
    assert (event["evaluation"]["status"], event["evaluation"]["status_reason"]) == ("fail", None)
    assert event["provenance"]["checked_content"]["digest"] == evaluated.change.plan.digest


def test_a_deployment_nothing_evaluated_is_one_subject_left_unevaluated(
    envelope: DeploymentEnvelope, evaluated: CAR
) -> None:
    run = unevaluated(
        Stage.POST_DEPLOY,
        _binding(),
        lambda assertion: deployment_contexts(assertion, envelope),
        _provenance(evaluated),
        detail="no evaluator for this platform",
        extra=None,
        settling=None,
    )
    (event,) = run.events
    assert (event["evaluation"]["status"], event["evaluation"]["status_reason"]) == (
        "not_evaluated",
        "evaluator_unavailable",
    )
    coverage = unit_coverage(
        IAC_CHANGE, Stage.POST_DEPLOY, envelope.digest, _binding(), run, "project_files", excepted_failures=()
    )
    assert coverage["subjects_in_scope"] == {
        "value": 1,
        "counted_from": "deployment_unit",
        "source_digest": envelope.digest,
        "removed_by_plan": 0,
        "excluded": [],
    }
    assert coverage["subjects_evaluated"] == 0 and coverage["gaps"] == [{"kind": "evaluator_unavailable", "count": 1}]
