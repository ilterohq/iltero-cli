"""One event per targeted subject, one when none; every answer becomes a verdict; nothing is dropped."""

from __future__ import annotations

import copy
from collections.abc import Sequence
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.assertions import PRODUCTION_APPROVED_ID
from iltero_schemas.canonical import digest_of
from iltero_schemas.change_types import IAC_CHANGE, evaluates_assertion
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.evaluation_fields import REASONS_A_POLICY_MAY_NOT_GIVE
from iltero_schemas.models.common.event import AssuranceEvent, Executor
from iltero_schemas.models.common.event_reasons import (
    RENDERED_PLAN_NOT_SENT,
    REPLAN_NOT_COMPARED,
    STATUS_REASONS,
)
from iltero_schemas.models.iac.scanner_evaluator import SCANNER_ONLY_REASONS
from iltero_schemas.opa import EvaluatorFailure, PolicyAnswer
from iltero_schemas.redaction.common.apply import Redacted

from iltero.assurance.assertions.loader import load_assertions
from iltero.assurance.bundle.build import EvaluatorBundle
from iltero.assurance.context.builder import PlanEnvelope, plan_contexts, plan_envelope
from iltero.assurance.context.subjects import named_in, resource_identity, subject_ref
from iltero.assurance.evaluation.compile import CompiledSet, compile_all
from iltero.assurance.evaluation.evaluator import Answer, Evaluation
from iltero.assurance.evaluation.opa_binary import OpaBinary
from iltero.assurance.evaluation.provenance import RunProvenance
from iltero.assurance.evaluation.runner import StageRun, evaluate_stage
from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.context.plan import PlanFacts, plan_facts
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.core.exceptions import EvaluatorError
from tests.conftest import STARTER_FILES, TERRAFORM
from tests.golden.iac.refresh import COMMIT, REFERENCE_TIME, RUN, SCOPE, SOURCE, UNIT

FIXTURES = Path(__file__).resolve().parents[4] / "tests" / "fixtures" / "iac" / "terraform"
# The shape the real evaluator records (``OpaAssertionEvaluator._environment``).
LIMITS: dict[str, Any] = {
    "timeout_seconds": 30.0,
    "memory_limit": {"bytes": 536870912, "enforced": False, "kind": "none"},
    "max_output_bytes": 1054720,
    "evaluations_per_process": 64,
    "input_bytes_per_process": 16 * 1024 * 1024,
    "capabilities_digest": "sha256:" + "d" * 64,
    "platform": "darwin-aarch64",
}
CONFIGURED: dict[str, Any] = {**LIMITS, "timeout_seconds": 30.0}
BINARY = OpaBinary(Path("/opa"), "0" * 64, "1.20.2", "override")
BUNDLE = EvaluatorBundle(
    Path("/bundle.tar.gz"), "sha256:" + "b" * 64, "sha256:" + "c" * 64, "local_bundle", None, None, None
)
DB = "aws_db_instance.payments"
BUCKET = "aws_s3_bucket.logs"
SECURITY_GROUP = "aws_security_group.db"


def _observations(subject_id: str, unknown: dict[str, str] | None = None) -> dict[str, Any]:
    return {"subject": {"kind": "resource", "id": subject_id}, "when": None, "unknown": unknown, "predicates": []}


def _result(address: str | None, status: str = "pass", unknown: dict[str, str] | None = None) -> PolicyAnswer:
    """A policy's answer about the resource at ``address``, echoing that subject's key."""
    if address is None:
        subject = None
    else:
        key = subject_ref(TargetKind.RESOURCE, [resource_identity("terraform_address", address, unit=UNIT)]).key
        subject = {"kind": "resource", "key": key}
    return PolicyAnswer(subject, status, f"{status}: fixed", _observations(str(address), unknown))


@dataclass
class FakeEvaluator:
    """Answers each assertion from a script; records what it was asked."""

    script: dict[str, list[Answer]]
    asked: dict[str, list[Any]]

    def evaluate(self, bundle: Path, bundle_digest: str, assertion_id: str, contexts: Sequence[Any]) -> Evaluation:
        self.asked[assertion_id] = list(contexts)
        return Evaluation(self.script.get(assertion_id, [_result(named_in(c["subject"])) for c in contexts]), LIMITS)

    def configured_limits(self) -> dict[str, Any]:
        return CONFIGURED


@pytest.fixture(scope="module")
def compiled() -> CompiledSet:
    loaded = load_assertions(STARTER_FILES).assertions
    return compile_all(
        [a for a in loaded if Stage.PLAN in a.assertion.stages and evaluates_assertion(IAC_CHANGE.name, a.assertion)],
        (),
        (),
    )


@pytest.fixture(scope="module")
def envelope() -> PlanEnvelope:
    facts = plan_facts(
        load_plan(FIXTURES / "plan-create.json"),
        TERRAFORM,
        policy_from_config(None),
        digests=TOOL_RUN_DIGESTS,
        saved_plan=None,
    )
    return plan_envelope(facts, run=RUN, reference_time=REFERENCE_TIME, scope=SCOPE, source=SOURCE, unit=UNIT, rules=())


@pytest.fixture(scope="module")
def run(envelope: PlanEnvelope) -> RunProvenance:
    return RunProvenance(
        run_id="run-1",
        unit="root",
        activity=IAC_CHANGE.name,
        source_commit=COMMIT,
        checked_content=envelope.facts.digest.checked(),
        executor=Executor(type="human", provider="local", ci_run_id=None),
        observed_at="2026-09-21T12:00:00.000Z",
        served_by=None,
    )


Script = dict[str, list[Answer]]


def _evaluate(compiled: CompiledSet, evaluator: Any, envelope: PlanEnvelope, run: RunProvenance) -> StageRun:
    """The plan stage checked by ``evaluator`` over the envelope's subjects."""
    return evaluate_stage(
        Stage.PLAN,
        compiled,
        BUNDLE,
        BINARY,
        evaluator,
        partial(plan_contexts, envelope=envelope),
        run,
        extra=None,
        settling=None,
    )


def _run(compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance, script: Script) -> StageRun:
    return _evaluate(compiled, FakeEvaluator(script, {}), envelope, run)


def _only(compiled: CompiledSet, *ids: str) -> CompiledSet:
    return replace(compiled, assertions=tuple(c for c in compiled.assertions if c.id in ids))


def test_one_event_per_targeted_subject_in_assertion_order_and_every_event_meets_the_contract(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    result = _run(compiled, envelope, run, {})
    ids = [(e["assertion"]["id"], named_in(e["subject"])) for e in result.events]
    assert result.stage is Stage.PLAN
    # An assertion with no subject of its own in the plan has one event about no subject.
    assert ids == [
        ("ILT.IAC.RESOURCE.AWS.CLOUDTRAIL.ALL_REGIONS", None),
        ("ILT.IAC.RESOURCE.AWS.CLOUDTRAIL.LOG_VALIDATION", None),
        ("ILT.IAC.RESOURCE.AWS.CONFIG.GLOBAL_RESOURCES_RECORDED", None),
        ("ILT.IAC.RESOURCE.AWS.CONFIG.RECORDER_ENABLED", None),
        ("ILT.IAC.RESOURCE.AWS.EC2.NO_OPEN_SSH_OR_RDP", SECURITY_GROUP),
        ("ILT.IAC.RESOURCE.AWS.IAM.NO_FULL_ADMIN_POLICY", None),
        ("ILT.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS", DB),
        ("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC", DB),
        ("ILT.IAC.RESOURCE.AWS.RDS.PRODUCTION_INSTANCE_CLASS", DB),
        ("ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED", DB),
        ("ILT.IAC.RESOURCE.AWS.S3.KMS_ENCRYPTED", BUCKET),
        ("ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED", BUCKET),
    ]
    assert result.status_counts == {"pass": 7, "not_applicable": 5}
    assert result.expected_events == 12 == sum(result.status_counts.values())
    for event in result.events:
        AssuranceEvent.model_validate(event)


def test_the_event_carries_the_verdict_the_subject_and_the_provenance(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    event = _run(_only(compiled, "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"), envelope, run, {}).events[0]
    compiled_one = _only(compiled, "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC").assertions[0]
    assert event["assertion"] == {
        "id": "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC",
        "version": "1.0.0",
        "digest": compiled_one.document_digest,
    }
    assert named_in(event["subject"]) == DB
    assert event["evaluation"] == {
        "activity": "iac_change",
        "stage": "plan",
        "status": "pass",
        "status_reason": None,
        "status_detail": None,
        "policy_reason": "pass: fixed",
        "observations": _observations(DB),
    }
    provenance = event["provenance"]
    assert provenance["run"] == {"id": "run-1", "unit": "root"}
    assert provenance["evaluator"] == {
        "engine": "opa",
        "version": "1.20.2",
        "digest": "sha256:" + "0" * 64,
        "limits": LIMITS,
    }
    assert provenance["bundle"] == {
        "kind": "local_bundle",
        "tarball_digest": BUNDLE.tarball_digest,
        "content_digest": None,
        "key_id": None,
    }
    assert provenance["assertion_source"] == "contract_starter"  # read where the contract package ships it
    assert provenance["assertion_source_digest"] == compiled_one.source_digest
    assert provenance["compiled_digest"] == compiled_one.module.digest
    assert provenance["compiler"]["version"] == compiled.compiler_version
    assert provenance["compiler"]["install"] == compiled.contract.install
    assert provenance["executor"] == {"type": "human", "provider": "local", "ci_run_id": None}
    assert provenance["checked_content"] == {
        "kind": "plan",
        "digest": run.checked_content.digest,
        "digest_version": "redacted-1",
        "tool": "terraform",
    }
    assert "filesystem_hardening" not in provenance and event["observed_at"] == "2026-09-21T12:00:00.000Z"


def test_the_input_digest_is_the_digest_of_the_document_the_evaluator_saw(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    fake = FakeEvaluator({}, {})
    result = _evaluate(_only(compiled, "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"), fake, envelope, run)
    (document,) = fake.asked["ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"]
    assert result.events[0]["provenance"]["input_digest"] == digest_of(document)


def test_an_assertion_with_no_subject_gets_one_not_applicable_event_without_an_input(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    facts = plan_facts(
        load_plan(FIXTURES / "plan-move.json"),
        TERRAFORM,
        policy_from_config(None),
        digests=TOOL_RUN_DIGESTS,
        saved_plan=None,
    )
    moved = plan_envelope(
        facts, run=RUN, reference_time=REFERENCE_TIME, scope=SCOPE, source=SOURCE, unit=UNIT, rules=()
    )
    result = _run(
        _only(compiled, "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"),
        moved,
        replace(run, checked_content=facts.digest.checked()),
        {},
    )
    (event,) = result.events
    assert event["subject"] == {"kind": "resource", "key": None, "identities": []}
    assert event["evaluation"]["status"] == "not_applicable"
    assert event["evaluation"]["status_reason"] == "no_subject_in_scope"
    assert event["provenance"]["input_digest"] is None
    assert event["provenance"]["evaluator"]["limits"] == CONFIGURED
    assert result.status_counts == {"not_applicable": 1} and result.expected_events == 1


def test_an_assertion_with_no_subject_never_starts_the_evaluator(compiled: CompiledSet, run: RunProvenance) -> None:
    facts = plan_facts(
        load_plan(FIXTURES / "plan-move.json"),
        TERRAFORM,
        policy_from_config(None),
        digests=TOOL_RUN_DIGESTS,
        saved_plan=None,
    )
    moved = plan_envelope(
        facts, run=RUN, reference_time=REFERENCE_TIME, scope=SCOPE, source=SOURCE, unit=UNIT, rules=()
    )
    fake = FakeEvaluator({}, {})
    one = _only(compiled, "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC")
    _evaluate(one, fake, moved, replace(run, checked_content=facts.digest.checked()))
    assert fake.asked == {}


def test_a_crash_with_a_long_message_is_still_an_error_event(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    failure = EvaluatorFailure("evaluator_crash", "the evaluator failed (exit code 2): " + "x" * 5000)
    result = _run(
        _only(compiled, "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"),
        envelope,
        run,
        {"ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC": [failure]},
    )
    (event,) = result.events
    assert event["evaluation"]["status_reason"] == "evaluator_crash"
    assert len(event["evaluation"]["status_detail"]) <= 2048
    assert event["evaluation"]["status_detail"].startswith("the evaluator failed (exit code 2): xxx")


@pytest.mark.parametrize(
    ("answer", "status", "reason", "detail"),
    [
        (_result(DB, "fail"), "fail", None, None),
        (_result(DB, "unknown", {"path": "resource.after.x", "reason": "redacted"}), "unknown", "redacted", None),
        (
            _result(DB, "unknown", {"path": "resource.after.x", "reason": "known_after_deploy"}),
            "unknown",
            "known_after_deploy",
            None,
        ),
        (_result(DB, "not_applicable"), "not_applicable", "when_guard_excluded", None),
        (
            EvaluatorFailure("output_overflow", "reason longer than 2048 bytes"),
            "error",
            "output_overflow",
            "reason longer than 2048 bytes",
        ),
        (
            EvaluatorFailure("output_contract_violation", "status is not one a policy may emit"),
            "error",
            "output_contract_violation",
            "status is not one a policy may emit",
        ),
        (
            EvaluatorFailure("evaluator_timeout", "timed out after 30000ms"),
            "error",
            "evaluator_timeout",
            "timed out after 30000ms",
        ),
        (
            EvaluatorFailure("evaluator_memory_limit", "out of memory"),
            "error",
            "evaluator_memory_limit",
            "out of memory",
        ),
        (EvaluatorFailure("evaluator_crash", "exit 2"), "error", "evaluator_crash", "exit 2"),
    ],
)
def test_each_kind_of_answer_becomes_the_verdict_it_deserves(
    compiled: CompiledSet,
    envelope: PlanEnvelope,
    run: RunProvenance,
    answer: Answer,
    status: str,
    reason: str | None,
    detail: str | None,
) -> None:
    result = _run(
        _only(compiled, "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"),
        envelope,
        run,
        {"ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC": [answer]},
    )
    (event,) = result.events
    evaluation = event["evaluation"]
    assert (evaluation["status"], evaluation["status_reason"], evaluation["status_detail"]) == (status, reason, detail)
    if isinstance(answer, PolicyAnswer):
        assert evaluation["policy_reason"] == answer.policy_reason and evaluation["observations"] == answer.observations
    else:
        assert evaluation["policy_reason"] is None and evaluation["observations"] is None
    assert result.status_counts == {status: 1}


@pytest.mark.parametrize(
    ("answer", "detail"),
    [
        (_result(DB, "unknown", {"path": "x", "reason": "something_else"}), "unknown reason is not in the contract"),
        (_result(DB, "unknown", None), "unknown reason is not in the contract"),
        (_result(DB, "unknown", {"path": "x", "reason": 7}), "unknown reason is not in the contract"),  # type: ignore[dict-item]
        (_result(BUCKET), "names a subject other than the one asked"),
        (
            _result(BUCKET, "unknown", {"path": "x", "reason": "something_else"}),
            "names a subject other than the one asked",
        ),
        (_result(None), "names a subject other than the one asked"),
        (PolicyAnswer({"kind": "change", "id": DB}, "pass", "r", _observations(DB)), "names a subject other"),
    ],
)
def test_an_answer_that_does_not_fit_the_contract_is_an_error_not_a_verdict(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance, answer: PolicyAnswer, detail: str
) -> None:
    result = _run(
        _only(compiled, "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"),
        envelope,
        run,
        {"ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC": [answer]},
    )
    evaluation = result.events[0]["evaluation"]
    assert evaluation["status"] == "error" and evaluation["status_reason"] == "output_contract_violation"
    assert detail in evaluation["status_detail"]


def _renamed(facts: PlanFacts, position: int, address: str) -> PlanFacts:
    tree = copy.deepcopy(facts.tree)
    tree["resources"][position]["address"] = address
    return PlanFacts(
        Redacted(tree, facts.observation.report),
        facts.digest,
        None,
        facts.iac_tool,
        facts.kept_copy,
        facts.resource_categories_digest,
    )


def test_an_answer_names_its_subject_by_its_key_however_long_the_address(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    """A key is a digest, so it is always short enough to echo. A shape in its place is not the subject asked about."""
    shaped = PolicyAnswer({"kind": "resource", "key": {"type": "string", "length": 71}}, "pass", "r", {})
    one = _only(compiled, "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC")
    assert _run(one, envelope, run, {"ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC": [shaped]}).status_counts == {"error": 1}
    long_address = "module." + "m" * 130 + ".aws_db_instance.payments"
    long_facts = _renamed(envelope.facts, 0, long_address)
    long_envelope = plan_envelope(
        long_facts, run=RUN, reference_time=REFERENCE_TIME, scope=SCOPE, source=SOURCE, unit=UNIT, rules=()
    )
    assert _run(one, long_envelope, run, {}).status_counts == {"pass": 1}


def test_every_unknown_reason_the_contract_lists_is_carried(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    # The reasons only a scanner's results or the runner give are not an evaluator's to give.
    for reason in sorted(STATUS_REASONS["unknown"] - REASONS_A_POLICY_MAY_NOT_GIVE):
        answer = _result(DB, "unknown", {"path": "resource.after.x", "reason": reason})
        result = _run(
            _only(compiled, "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"),
            envelope,
            run,
            {"ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC": [answer]},
        )
        assert result.events[0]["evaluation"]["status_reason"] == reason


def test_a_policy_may_give_neither_a_scanner_s_reason_nor_one_a_writer_sets_from_what_the_record_says() -> None:
    assert REASONS_A_POLICY_MAY_NOT_GIVE == SCANNER_ONLY_REASONS | {RENDERED_PLAN_NOT_SENT, REPLAN_NOT_COMPARED}


@pytest.mark.parametrize("reason", sorted(STATUS_REASONS["unknown"] & REASONS_A_POLICY_MAY_NOT_GIVE))
def test_a_policy_that_gives_a_reason_only_a_scanner_or_the_runner_may_give_is_an_error_not_a_verdict(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance, reason: str
) -> None:
    """The contract refuses such a reason from a policy, so one bad answer must not stop the stage."""
    answer = _result(DB, "unknown", {"path": "resource.after.x", "reason": reason})
    result = _run(
        _only(compiled, "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"),
        envelope,
        run,
        {"ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC": [answer]},
    )
    evaluation = result.events[0]["evaluation"]
    assert evaluation["status"] == "error" and evaluation["status_reason"] == "output_contract_violation"


# The one shipped plan assertion only scanners decide, and the policies of the plan it is about in these tests.
FULL_ADMIN = "ILT.IAC.RESOURCE.AWS.IAM.NO_FULL_ADMIN_POLICY"
POLICY = "aws_iam_policy.admin"
OTHER_POLICY = "aws_iam_policy.audit"


def with_policies(envelope: PlanEnvelope, *addresses: str) -> PlanEnvelope:
    """The envelope's plan with IAM policies added, which only scanners decide the check of."""
    tree = copy.deepcopy(envelope.facts.tree)
    for address in addresses:
        policy = copy.deepcopy(tree["resources"][0])
        policy.update({"address": address, "type": "aws_iam_policy", "name": address.split(".")[1]})
        tree["resources"].append(policy)
    facts = PlanFacts(
        Redacted(tree, envelope.facts.observation.report),
        envelope.facts.digest,
        None,
        envelope.facts.iac_tool,
        envelope.facts.kept_copy,
        envelope.facts.resource_categories_digest,
    )
    return plan_envelope(facts, run=RUN, reference_time=REFERENCE_TIME, scope=SCOPE, source=SOURCE, unit=UNIT, rules=())


def test_an_assertion_only_scanners_decide_is_not_evaluated_for_each_subject_in_scope(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    """With no scanner report, nothing decided it: never a pass, and each event names the input it was about."""
    with_two = with_policies(envelope, POLICY, OTHER_POLICY)
    result = _run(_only(compiled, FULL_ADMIN), with_two, run, {})
    assert result.status_counts == {"not_evaluated": 2}
    for event in result.events:
        evaluation = event["evaluation"]
        assert (evaluation["status"], evaluation["status_reason"]) == ("not_evaluated", "no_scanner_report")
        assert event["provenance"]["evaluator"] is None and event["provenance"]["input_digest"] is not None
        AssuranceEvent.model_validate(event)
    assert sorted(named_in(event["subject"]) for event in result.events) == [POLICY, OTHER_POLICY]


def test_an_assertion_of_another_stage_is_refused(envelope: PlanEnvelope, run: RunProvenance) -> None:
    loaded = load_assertions(STARTER_FILES).assertions
    other = compile_all([a for a in loaded if a.assertion.id == PRODUCTION_APPROVED_ID], (), ())
    with pytest.raises(
        EvaluatorError,
        match=f"{PRODUCTION_APPROVED_ID} is evaluated at pre_deploy, but this run evaluates the plan stage",
    ):
        _run(other, envelope, run, {})


def test_an_evaluator_that_answers_the_wrong_number_of_inputs_is_a_defect(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    with pytest.raises(EvaluatorError, match="answered only 2 of 1 inputs"):
        _run(
            _only(compiled, "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"),
            envelope,
            run,
            {"ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC": [_result(DB), _result(DB)]},
        )


def test_the_sum_of_the_counts_is_the_number_of_expected_events(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    script: Script = {
        "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC": [EvaluatorFailure("evaluator_crash", "exit 2")],
        "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED": [_result(BUCKET, "fail")],
    }
    result = _run(compiled, envelope, run, script)
    assert result.status_counts == {"pass": 5, "fail": 1, "error": 1, "not_applicable": 5}
    assert sum(result.status_counts.values()) == result.expected_events == len(result.events) == 12
