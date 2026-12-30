"""One context per matching subject, exactly the profile's parts, checked against the contract, digested."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.ast import Assertion, parse
from iltero_schemas.canonical import canonical_bytes, change_digest, digest_of
from iltero_schemas.change_types import IAC_CHANGE, evaluates_assertion
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.checked_content import checked_plan
from iltero_schemas.models.common.context import MAX_INPUT_BYTES, AssuranceContext
from iltero_schemas.models.common.context_parts import OrganizationScope, Source
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.profiles import profile_for
from iltero_schemas.redaction.common.apply import Redacted, redacted_marker
from iltero_schemas.vectors import VECTORS

from iltero.assurance.context.builder import (
    EvaluationRun,
    PlanEnvelope,
    contract_context,
    plan_contexts,
    plan_envelope,
    targets,
)
from iltero.assurance.context.not_reported import NOT_REPORTED
from iltero.assurance.context.subjects import resource_identity, subject_ref
from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.context.plan import PlanFacts, SavedPlanFile, plan_facts
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.core.exceptions import EvaluatorError, InvalidInputError, UsageError
from tests.conftest import STARTER_FILES, TERRAFORM
from tests.golden.iac.refresh import COMMIT, REFERENCE_TIME, RUN, SCOPE, SOURCE, UNIT

FIXTURES = Path(__file__).resolve().parents[4] / "tests" / "fixtures" / "iac" / "terraform"
FULL_SCOPE = OrganizationScope(
    organization={"id": "org-1"},
    workspace={"id": "ws-1"},
    environment={"name": "production", "production": True, "allowed_pipeline_definitions": []},
)
FULL_SOURCE = Source(
    vcs="git",
    commit={"sha": COMMIT},
    ref={"type": "branch", "name": "main"},
    repository={"name": "acme/platform-infra"},
    pull_request={"id": "842"},
)


# The ids of the test's own assertions: one about a resource, one about the change.
RESOURCE_ID = "T.IAC.RESOURCE.AWS.RDS.A"
CHANGE_ID = "T.IAC.CHANGE.TEST.A"


def _assertion(text: str, assertion_id: str = RESOURCE_ID) -> Assertion:
    return parse(
        f"apiVersion: iltero.com/v1\nkind: TechnicalAssertion\nmetadata:\n  id: {assertion_id}\n  version: '1.0.0'\n"
        "  title: t\nspec:\n  change_type: iac_change\n" + text
    )


RDS = _assertion(
    "  stage: plan\n  target: {kind: resource, resources: [{tool: terraform, "
    "provider: aws, resource_types: [aws_db_instance]}]}\n"
    "  assert: {path: resource.after.storage_encrypted, equal: true}\n"
)


@pytest.fixture(scope="module")
def facts() -> PlanFacts:
    return plan_facts(
        load_plan(FIXTURES / "plan-create.json"),
        TERRAFORM,
        policy_from_config(None),
        digests=TOOL_RUN_DIGESTS,
        saved_plan=None,
    )


@pytest.fixture(scope="module")
def envelope(facts: PlanFacts) -> PlanEnvelope:
    return plan_envelope(
        facts, run=RUN, reference_time=REFERENCE_TIME, scope=FULL_SCOPE, source=FULL_SOURCE, unit=UNIT, rules=()
    )


def test_one_context_per_matching_subject_with_exactly_the_profile_parts(envelope: PlanEnvelope) -> None:
    contexts = plan_contexts(RDS, envelope)
    identity = resource_identity("terraform_address", "aws_db_instance.payments", unit=UNIT)
    assert [context.subject for context in contexts] == [subject_ref(TargetKind.RESOURCE, [identity])]
    assert contexts[0].subject.name == "aws_db_instance.payments"
    document = contexts[0].document
    present = {part for part, value in document.items() if value is not None}
    assert present == {"apiVersion", "kind"} | profile_for(IAC_CHANGE.name, Stage.PLAN, TargetKind.RESOURCE).roots
    # The contract writes every part. A part outside the profile is written as null.
    assert set(document) == {field.alias or name for name, field in AssuranceContext.model_fields.items()}
    assert document["evaluation"] == {
        "id": "golden-run",
        "activity": "iac_change",
        "stage": "plan",
        "timestamp": "2026-09-21T12:00:00.000Z",
        "assertion": {"id": RESOURCE_ID, "version": "1.0.0"},
    }
    assert document["subject"] == {
        "kind": "resource",
        "key": contexts[0].subject.key,
        "identities": [{"scheme": "terraform_address", "value": "aws_db_instance.payments", "scope": {"unit": "root"}}],
    }
    assert document["resource"]["id"] == "aws_db_instance.payments"
    assert document["resource"]["after"]["storage_encrypted"] is True
    assert contexts[0].digest == digest_of(document)


def test_the_shared_parts_carry_the_scope_the_source_and_the_plan_digests(envelope: PlanEnvelope) -> None:
    common = envelope.common
    assert common["organization_scope"] == {
        "organization": {"id": "org-1"},
        "workspace": {"id": "ws-1"},
        "environment": {"name": "production", "production": True, "allowed_pipeline_definitions": []},
    }
    assert common["source"] == {
        "vcs": "git",
        "commit": {"sha": COMMIT},
        "repository": {"name": "acme/platform-infra"},
        "ref": {"type": "branch", "name": "main"},
        "pull_request": {"id": "842"},
    }
    assert common["reference_time"] == {
        "value": "2026-09-21T12:00:00.000Z",
        "source": "runner_clock",
    }
    plan = common["plan"]
    assert plan["digest"] == envelope.facts.digest.value and plan["digest_version"] == "redacted-1"
    assert plan["artifact_digest"] is None and plan["artifact_digest_source"] == "not_provided"
    assert plan["source_commit"] == COMMIT
    assert (plan["tool"], plan["format_version"], plan["tool_version"]) == ("terraform", "1.2", "1.14.0")
    assert plan["complete"] is True and plan["applyable"] is True
    assert len(plan["resources"]) == 20 and plan["resources"][0] == {
        "id": "aws_db_instance.payments",
        "provider": "aws",
        "type": "aws_db_instance",
        "category": "rds_instance",
        "action": "create",
        "module": None,
    }
    assert common["change"]["resources"] == plan["resources"]
    # The change lists each resource with the same category the plan's index gives it.
    assert common["change"]["resources"][0]["category"] == "rds_instance"


def test_null_where_scope_and_source_lack_a_value_and_the_basis_follows_the_digest(facts: PlanFacts) -> None:
    with_binary = PlanFacts(
        facts.observation,
        facts.digest,
        SavedPlanFile("sha256:" + "b" * 64, "tfplan"),
        facts.iac_tool,
        facts.kept_copy,
        facts.resource_categories_digest,
    )
    envelope = plan_envelope(
        with_binary,
        run=RUN,
        reference_time=REFERENCE_TIME,
        scope=OrganizationScope(),
        source=Source(vcs="git", commit={"sha": COMMIT}),
        unit="root",
        rules=(),
    )
    common = envelope.common
    assert common["organization_scope"] == {"organization": None, "workspace": None, "environment": None}
    assert common["source"] == {
        "vcs": "git",
        "commit": {"sha": COMMIT},
        "repository": None,
        "ref": None,
        "pull_request": None,
    }
    assert common["plan"]["artifact_digest"] == "sha256:" + "b" * 64
    assert common["plan"]["artifact_digest_source"] == "saved_plan"
    contexts = plan_contexts(RDS, envelope)
    assert contexts[0].document["subject"]["identities"][0]["scope"] == {"unit": "root"}


def test_a_type_or_provider_that_matches_nothing_yields_no_context(envelope: PlanEnvelope) -> None:
    other_type = _assertion(
        "  stage: plan\n  target: {kind: resource, resources: [{tool: terraform, "
        "provider: aws, resource_types: [aws_rds_cluster]}]}\n"
        "  assert: {path: resource.after.x, equal: true}\n"
    )
    other_provider = _assertion(
        "  stage: plan\n"
        "  target: {kind: resource, resources: [{tool: terraform, "
        "provider: google, resource_types: [aws_db_instance]}]}\n"
        "  assert: {path: resource.after.x, equal: true}\n",
        "T.IAC.RESOURCE.GOOGLE.SQL.A",
    )
    assert plan_contexts(other_type, envelope) == []
    assert plan_contexts(other_provider, envelope) == []


def test_a_resource_another_tool_read_is_not_a_subject(envelope: PlanEnvelope) -> None:
    entry = next(entry for entry in envelope.index.subjects if entry.id == "aws_db_instance.payments")
    assert targets(RDS, entry, "terraform")
    assert not targets(RDS, entry, "another")


def test_several_types_match_in_plan_order(envelope: PlanEnvelope) -> None:
    both = _assertion(
        "  stage: plan\n"
        "  target: {kind: resource, resources: [{tool: terraform, "
        "provider: aws, resource_types: [aws_s3_bucket, aws_db_instance]}]}\n"
        "  assert: {path: resource.after.x, equal: true}\n"
    )
    subjects = [context.subject.name for context in plan_contexts(both, envelope)]
    assert subjects == ["aws_db_instance.payments", "aws_s3_bucket.logs"]


def test_only_a_plan_stage_resource_assertion_is_accepted(envelope: PlanEnvelope) -> None:
    change = _assertion(
        "  stage: pre_deploy\n  target: {kind: change}\n  assert: {exists: {in: approvals}}\n", CHANGE_ID
    )
    with pytest.raises(ValueError, match=f"{CHANGE_ID} is not a plan-stage resource assertion"):
        plan_contexts(change, envelope)


def test_every_starter_plan_assertion_builds_contexts_the_contract_accepts(envelope: PlanEnvelope) -> None:
    subjects: dict[str, list[str]] = {}
    for path in STARTER_FILES:
        assertion = parse(path.read_text(encoding="utf-8"))
        if Stage.PLAN in assertion.stages and evaluates_assertion(IAC_CHANGE.name, assertion):
            subjects[assertion.id] = [context.subject.name for context in plan_contexts(assertion, envelope)]
    # The assertions only a scanner decides have no subject of theirs in this plan.
    assert subjects == {
        "ILT.IAC.RESOURCE.AWS.CLOUDTRAIL.ALL_REGIONS": [],
        "ILT.IAC.RESOURCE.AWS.CLOUDTRAIL.LOG_VALIDATION": [],
        "ILT.IAC.RESOURCE.AWS.CONFIG.RECORDER_ENABLED": [],
        "ILT.IAC.RESOURCE.AWS.CONFIG.GLOBAL_RESOURCES_RECORDED": [],
        "ILT.IAC.RESOURCE.AWS.EC2.NO_OPEN_SSH_OR_RDP": ["aws_security_group.db"],
        "ILT.IAC.RESOURCE.AWS.IAM.NO_FULL_ADMIN_POLICY": [],
        "ILT.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS": ["aws_db_instance.payments"],
        "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC": ["aws_db_instance.payments"],
        "ILT.IAC.RESOURCE.AWS.RDS.PRODUCTION_INSTANCE_CLASS": ["aws_db_instance.payments"],
        "ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED": ["aws_db_instance.payments"],
        "ILT.IAC.RESOURCE.AWS.S3.KMS_ENCRYPTED": ["aws_s3_bucket.logs"],
        "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED": ["aws_s3_bucket.logs"],
    }


def _with_resource(facts: PlanFacts, position: int, **fields: Any) -> PlanFacts:
    tree = copy.deepcopy(facts.tree)
    tree["resources"][position].update(fields)
    return PlanFacts(
        Redacted(tree, facts.observation.report),
        facts.digest,
        None,
        facts.iac_tool,
        facts.kept_copy,
        facts.resource_categories_digest,
    )


@pytest.mark.parametrize(
    ("run", "unit", "message"),
    [
        (
            EvaluationRun("run-1", IAC_CHANGE.name, "not a timestamp with secret-value"),
            UNIT,
            "run timestamp: String should match",
        ),
        (EvaluationRun("", IAC_CHANGE.name, "2026-09-21T12:00:00.000Z"), UNIT, "run id: String should have at least 1"),
        (RUN, "Net work", "unit: "),
    ],
)
def test_a_run_value_the_contract_refuses_is_a_usage_error_before_any_context(
    facts: PlanFacts, run: EvaluationRun, unit: str, message: str
) -> None:
    with pytest.raises(UsageError) as info:
        plan_envelope(facts, run=run, reference_time=REFERENCE_TIME, scope=SCOPE, source=SOURCE, unit=unit, rules=())
    assert message in str(info.value)
    assert "secret-value" not in str(info.value)


def test_a_document_the_contract_refuses_is_a_defect_reported_without_values(facts: PlanFacts) -> None:
    broken = plan_envelope(
        _with_resource(facts, 0, action="secret-value"),
        run=RUN,
        reference_time=REFERENCE_TIME,
        scope=SCOPE,
        source=SOURCE,
        unit=UNIT,
        rules=(),
    )
    with pytest.raises(EvaluatorError) as info:
        plan_contexts(RDS, broken)
    message = str(info.value)
    assert (
        f"The evaluation input the CLI built for {RESOURCE_ID} about aws_db_instance.payments "
        "breaks iltero-schemas rules" in message
    )
    assert "resource.action: Input should be" in message
    assert "secret-value" not in message


@pytest.mark.parametrize(
    ("value", "message"),
    [(2**53, "has no canonical JSON form"), ("x" * (MAX_INPUT_BYTES + 1), f"is larger than {MAX_INPUT_BYTES} bytes")],
    ids=["a number too large to write exactly", "more bytes than an input may have"],
)
def test_an_input_the_pipeline_s_own_values_make_unusable_is_refused_as_an_input(
    facts: PlanFacts, value: Any, message: str
) -> None:
    # The values given here leave nothing unknown, so no argument is listed as unknown either.
    known = TERRAFORM.resource_data_after_deployment(facts.resources[0]["tool_data"])
    given = plan_envelope(
        _with_resource(facts, 0, after={"field": value}, tool_data=known),
        run=RUN,
        reference_time=REFERENCE_TIME,
        scope=SCOPE,
        source=SOURCE,
        unit=UNIT,
        rules=(),
    )
    with pytest.raises(InvalidInputError, match=message):
        plan_contexts(RDS, given)


def test_a_hidden_related_address_is_carried_as_a_marker_not_an_abort(facts: PlanFacts) -> None:
    related = copy.deepcopy(facts.resources[0]["related"])
    related.append(
        {
            "address": redacted_marker("sensitive_value_reuse", "x"),
            "type": "aws_db_parameter_group",
            "relation": "targets",
            "via": ["parameter_group_name"],
            "resource": None,
            "tool_data": {"tool": "terraform", "match": "instance"},
        }
    )
    envelope = plan_envelope(
        _with_resource(facts, 0, related=related),
        run=RUN,
        reference_time=REFERENCE_TIME,
        scope=SCOPE,
        source=SOURCE,
        unit=UNIT,
        rules=(),
    )
    (context,) = plan_contexts(RDS, envelope)
    assert context.document["resource"]["related"][-1]["address"]["__redacted"] is True


def test_each_context_owns_its_document(envelope: PlanEnvelope) -> None:
    both = _assertion(
        "  stage: plan\n"
        "  target: {kind: resource, resources: [{tool: terraform, "
        "provider: aws, resource_types: [aws_s3_bucket, aws_db_instance]}]}\n"
        "  assert: {path: resource.after.x, equal: true}\n"
    )
    first, second = plan_contexts(both, envelope)
    assert first.document["plan"] is not second.document["plan"]
    assert first.document["plan"] is not envelope.common["plan"]
    first.document["plan"]["resources"].clear()
    assert second.document["plan"]["resources"] == envelope.common["plan"]["resources"]


def test_the_document_is_ordered_as_the_contract_lists_its_parts(envelope: PlanEnvelope) -> None:
    document: dict[str, Any] = plan_contexts(RDS, envelope)[0].document
    parts = [
        "apiVersion",
        "kind",
        "evaluation",
        "organization_scope",
        "reference_time",
        "source",
        "change",
        "plan",
        "subject",
        "resource",
    ]
    assert [part for part, value in document.items() if value is not None] == parts


def test_the_change_digest_is_the_digest_over_the_units_own_plan_in_its_environment(envelope: PlanEnvelope) -> None:
    environment = envelope.common["organization_scope"]["environment"]["name"]
    expected = change_digest("iac_change", UNIT, environment, _checked(envelope.facts.digest.value))
    assert envelope.change_digest == expected
    assert plan_contexts(RDS, envelope)[0].document["change"]["digest"] == expected


@pytest.mark.parametrize("flag", ["tool_version", "complete", "applyable"])
def test_a_plan_fact_the_tool_did_not_report_is_the_not_reported_marker(facts: PlanFacts, flag: str) -> None:
    tree = {**facts.tree, flag: None}
    unreported = PlanFacts(
        Redacted(tree, facts.observation.report),
        facts.digest,
        None,
        facts.iac_tool,
        facts.kept_copy,
        facts.resource_categories_digest,
    )
    envelope = plan_envelope(
        unreported, run=RUN, reference_time=REFERENCE_TIME, scope=SCOPE, source=SOURCE, unit=UNIT, rules=()
    )
    marker = {"__unknown": True, "reason": "not_reported_by_tool"}
    assert envelope.common["plan"][flag] == marker == NOT_REPORTED.model_dump(mode="json")
    assert plan_contexts(RDS, envelope)[0].document["plan"][flag] == marker


# Every context the contract lists, by its path from the contexts folder, such as ``iac/post_verify.json``.
CONTEXT_VECTORS = [
    Path(str(VECTORS)) / "contexts" / name
    for name in sorted(json.loads((Path(str(VECTORS)) / "contexts" / "digests.json").read_bytes()))
]


@pytest.mark.parametrize("vector", CONTEXT_VECTORS)
def test_each_contract_context_vector_is_written_back_byte_for_byte(vector: Path) -> None:
    document = json.loads(vector.read_text(encoding="utf-8"))
    subject = document["subject"]
    ref = subject_ref(TargetKind(subject["kind"]), [Identity.model_validate(each) for each in subject["identities"]])
    written = contract_context(ref, document, "vector", vector.name)
    assert canonical_bytes(written.document) == canonical_bytes(document)
    assert written.digest == digest_of(document)


def _checked(plan_digest: str) -> dict[str, str]:
    """The checked content a Terraform plan with ``plan_digest`` names, as the change digest takes it."""
    content: dict[str, str] = checked_plan(plan_digest, "redacted-1", "terraform").model_dump(mode="json")
    return content


# The three values the storage encryption assertion reads, beside ``storage_encrypted``, to leave a replica or a
# restored instance unknown until it exists.
SOURCE_OF_THE_STORAGE = ("replicate_source_db", "restore_to_point_in_time", "resource_id")


@pytest.mark.parametrize(
    "given",
    [
        {"replicate_source_db": "orders-primary", "restore_to_point_in_time": [], "resource_id": "db-EXAMPLE"},
        {
            "replicate_source_db": None,
            "restore_to_point_in_time": [
                {
                    "restore_time": None,
                    "source_db_instance_automated_backups_arn": None,
                    "source_db_instance_identifier": "orders-primary",
                    "source_dbi_resource_id": None,
                    "use_latest_restorable_time": True,
                }
            ],
            "resource_id": None,
        },
    ],
    ids=["a replica", "a point-in-time restore"],
)
def test_an_rds_instance_s_input_keeps_where_its_storage_comes_from_as_the_plan_gives_it(
    tmp_path: Path, given: dict[str, Any]
) -> None:
    plan = json.loads((FIXTURES / "plan-create.json").read_bytes())
    change = next(each for each in plan["resource_changes"] if each["address"] == "aws_db_instance.payments")["change"]
    for name in SOURCE_OF_THE_STORAGE:
        change["after"][name] = given[name]
        change["after_unknown"].pop(name, None)
        change["after_sensitive"].pop(name, None)
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan), encoding="utf-8")
    facts = plan_facts(load_plan(path), TERRAFORM, policy_from_config(None), digests=TOOL_RUN_DIGESTS, saved_plan=None)
    envelope = plan_envelope(
        facts, run=RUN, reference_time=REFERENCE_TIME, scope=FULL_SCOPE, source=FULL_SOURCE, unit=UNIT, rules=()
    )
    (context,) = plan_contexts(RDS, envelope)
    after = context.document["resource"]["after"]
    assert {name: after[name] for name in SOURCE_OF_THE_STORAGE} == given


def test_an_rds_instance_s_input_says_an_id_aws_has_not_given_yet_is_unknown(envelope: PlanEnvelope) -> None:
    (context,) = plan_contexts(RDS, envelope)
    after = context.document["resource"]["after"]
    assert (after["replicate_source_db"], after["restore_to_point_in_time"]) == (None, [])
    assert after["resource_id"] == {"__unknown": True, "present": True, "reason": "known_after_deploy"}
