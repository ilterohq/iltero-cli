"""The pre-deploy input: the change of one unit, beside the plan the record checked, and the reply."""

from __future__ import annotations

import dataclasses

import pytest
from iltero_schemas.canonical import change_digest, digest_of
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.checked_content import checked_plan
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer
from iltero_schemas.profiles import reads_server_held_parts

from iltero.assurance.context.builder import PlanEnvelope, plan_envelope
from iltero.assurance.context.subjects import subject_ref, unit_subject_identity
from iltero.assurance.evaluation.compile import CompiledAssertion
from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.context.change import ChangeEnvelope, change_contexts, change_envelope
from iltero.assurance.iac.context.plan import plan_facts
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.rules import load_rules
from iltero.assurance.server_reply import NO_REPLY
from iltero.commands.iac.check import StageChoice
from iltero.core.exceptions import IntegrityError
from tests.conftest import TERRAFORM, TERRAFORM_FIXTURES, shipped_file
from tests.golden.iac.refresh import REFERENCE_TIME, RUN, SCOPE, SOURCE, UNIT
from tests.plan_digests import served_digests

POLICY = policy_from_config(None)
APPROVAL = "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED"
UNKNOWN = {"__unknown": True, "reason": "not_supplied_by_the_server"}
# A pre-deploy input names its run by Iltero's run id, a UUID.
RUN_ID = "5f0c3a2e-7b1d-4c9a-8e2f-1a2b3c4d5e6f"


@pytest.fixture
def shared() -> PlanEnvelope:
    # Only a run the server opened has a pre-deploy stage, so its plan is named by the keyed digest.
    facts = plan_facts(
        load_plan(TERRAFORM_FIXTURES / "plan-create.json"), TERRAFORM, POLICY, digests=served_digests(), saved_plan=None
    )
    run = dataclasses.replace(RUN, id=RUN_ID)
    return plan_envelope(facts, run=run, reference_time=REFERENCE_TIME, scope=SCOPE, source=SOURCE, unit=UNIT, rules=())


def _rule(stage: Stage, assertion_id: str) -> CompiledAssertion:
    compiled = load_rules(
        [shipped_file(f"{assertion_id}.yaml")], [], activity=IAC_CHANGE, stage=stage, read=None
    ).compiled
    # The stage's built-in checks are gathered with the one named.
    (rule,) = [each for each in compiled.assertions if each.id == assertion_id]
    return rule


def _digest(shared: PlanEnvelope) -> str:
    environment = shared.common["organization_scope"]["environment"]["name"]
    return change_digest("iac_change", "root", environment, _checked(shared.facts.digest.value))


def _envelope(shared: PlanEnvelope) -> ChangeEnvelope:
    return change_envelope(shared, NO_REPLY, POLICY, None)[0]


def test_one_input_about_the_change_that_meets_the_contract(shared: PlanEnvelope) -> None:
    (context,) = change_contexts(_rule(Stage.PRE_DEPLOY, APPROVAL), _envelope(shared))
    document = context.document
    AssuranceContext.model_validate(document)
    assert document["evaluation"]["stage"] == "pre_deploy"
    assert document["subject"] == {
        "kind": "change",
        "key": subject_ref(TargetKind.CHANGE, [unit_subject_identity("root")]).key,
        "identities": [{"scheme": "iltero_unit", "value": "root", "scope": None}],
    }
    assert document["change"]["digest"] == _digest(shared)
    assert document["change"]["resources"] == shared.common["change"]["resources"]
    assert context.digest == digest_of(document)


def test_without_a_server_every_fact_is_unknown(shared: PlanEnvelope) -> None:
    (context,) = change_contexts(_rule(Stage.PRE_DEPLOY, APPROVAL), _envelope(shared))
    assert [context.document[part] for part in ("approvals", "evaluations")] == [UNKNOWN] * 2
    # No evaluation input carries exceptions.
    assert "exceptions" not in context.document


def test_the_input_names_the_run_an_approval_of_a_run_would_name(shared: PlanEnvelope) -> None:
    (context,) = change_contexts(_rule(Stage.PRE_DEPLOY, APPROVAL), _envelope(shared))
    assert context.document["run"] == {"id": RUN_ID}


def test_the_reply_passes_through_the_redaction_policy(shared: PlanEnvelope) -> None:
    """The reply enter the input through the redaction policy. Unknown markers hold nothing it hides."""
    envelope, report = change_envelope(shared, NO_REPLY, POLICY, None)
    assert envelope.given_parts == NO_REPLY.parts(apply_job=True) and report.redacted == []


def test_an_assertion_of_another_stage_is_refused(shared: PlanEnvelope) -> None:
    with pytest.raises(ValueError, match="not a pre-deploy change assertion"):
        change_contexts(_rule(Stage.PLAN, "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED"), _envelope(shared))


def test_a_reply_issued_for_no_change_or_for_this_change_is_accepted() -> None:
    digest = "sha256:" + "a" * 64
    NO_REPLY.check_change(digest)
    dataclasses.replace(NO_REPLY, served_by="server", change_digest=digest).check_change(digest)


def test_a_reply_issued_for_another_change_is_refused() -> None:
    reply = dataclasses.replace(NO_REPLY, served_by="server", change_digest="sha256:" + "b" * 64)
    with pytest.raises(IntegrityError, match="sent its reply for change"):
        reply.check_change("sha256:" + "a" * 64)


def test_without_a_server_the_reply_comes_from_nowhere_and_every_part_is_the_marker() -> None:
    assert NO_REPLY.served_by == "none" and NO_REPLY.change_digest is None
    assert all(isinstance(part, NotSuppliedByTheServer) for part in (NO_REPLY.approvals, NO_REPLY.evaluations))
    parts = ("evaluations", "approvals", "commit_review", "verified_source")
    assert NO_REPLY.parts(apply_job=False) == dict.fromkeys(parts, UNKNOWN)


def test_an_infrastructure_change_s_input_carries_the_apply_job_s_details_and_their_timing_as_unknown() -> None:
    """Without parts from a server, the apply job's details and the timing worked out from them are unknown."""
    parts = NO_REPLY.parts(apply_job=True)
    assert parts["apply_job_details"] == UNKNOWN
    assert parts["apply_job_timing"] == {
        "plan_age_seconds": UNKNOWN,
        "approvals_given_before_plan_stage_record_accepted": UNKNOWN,
        "approvals_given_after_plan_stage_record_accepted": UNKNOWN,
    }


def test_of_the_stages_this_cli_runs_for_an_iac_change_only_pre_deploy_reads_server_held_parts() -> None:
    """The contract says which stages read the server's reply; a session downloads it for exactly those."""
    stages = [Stage(choice.value) for choice in StageChoice]
    assert [stage for stage in stages if reads_server_held_parts(IAC_CHANGE.name, stage)] == [Stage.PRE_DEPLOY]


def _checked(plan_digest: str) -> dict[str, str]:
    """The checked content a Terraform plan with ``plan_digest`` names, as the change digest takes it."""
    content: dict[str, str] = checked_plan(plan_digest, "1", "terraform").model_dump(mode="json")
    return content
