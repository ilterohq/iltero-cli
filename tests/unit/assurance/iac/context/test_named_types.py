"""The resource types a stage's rules name keep resources of those types in scope.

A plan stage leaves out of scope the resources that create nothing outside the IaC tool, such as a random id. When a
rule of the stage names one of those types, the resources of that type stay in scope, so the rule evaluates them. The
contract decides which types a target names. The CLI gives it the target each rule's document declares: an
assertion's document, or a hand-written rule's manifest entry.
"""

from __future__ import annotations

from pathlib import Path

from iltero.assurance.assertions.loader import LoadedAssertion, load_bytes
from iltero.assurance.evaluation.compile import from_assertion, from_custom_policy
from iltero.assurance.evaluation.custom_policy import load_custom_policy
from iltero.assurance.iac.context.plan import index_plan, named_types_of, plan_facts
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from tests.conftest import TERRAFORM, TERRAFORM_FIXTURES
from tests.unit.assurance.evaluation.test_custom_policy import _reads, _source

# A check of a project's own on a random password, a type that creates nothing outside the tool.
PASSWORD_CHECK = b"""\
apiVersion: iltero.com/v1
kind: TechnicalAssertion
metadata:
  id: ACME.IAC.RESOURCE.RANDOM.PASSWORD.LONG_ENOUGH
  version: "1.0.0"
  title: A generated password is at least 16 characters long
spec:
  change_type: iac_change
  stage: plan
  target:
    kind: resource
    resources:
      - tool: terraform
        provider: random
        resource_types: [random_password]
  assert:
    path: resource.after.length
    greater_than_or_equal: 16
"""
# A hand-written rule's manifest, on the same type.
PASSWORD_MANIFEST = """\
apiVersion: iltero.com/v1
kind: PolicySource
metadata: {name: acme-policies}
spec:
  policies:
    - title: A generated password is long enough
      assertion: {id: ACME.IAC.RESOURCE.RANDOM.PASSWORD.LONG_ENOUGH, version: "1.0.0"}
      stage: plan
      target: {kind: resource, resources: [{tool: terraform, provider: random, resource_types: [random_password]}]}
      file: policy.rego
"""
PASSWORD_POLICY = 'package iltero.assertions["ACME.IAC.RESOURCE.RANDOM.PASSWORD.LONG_ENOUGH"]\n\nevaluate := []\n'
NAMED = frozenset({("random", "random_password")})


def _password_check() -> LoadedAssertion:
    loaded = load_bytes(Path("password.yaml"), PASSWORD_CHECK)
    assert isinstance(loaded, LoadedAssertion), loaded
    return loaded


def _excluded(named_types: frozenset[tuple[str, str]]) -> dict[str | None, str]:
    plan = TERRAFORM_FIXTURES / "plan-providers.json"
    facts = plan_facts(
        TERRAFORM.read_plan(plan), TERRAFORM, policy_from_config(None), digests=TOOL_RUN_DIGESTS, saved_plan=None
    )
    return {entry.id: entry.reason for entry in index_plan(facts, named_types).excluded}


def test_the_loader_keeps_the_target_an_assertion_s_document_declares() -> None:
    (selector,) = _password_check().declared_target.resources or []
    assert selector.model_dump(mode="json")["resource_types"] == ["random_password"]


def test_the_types_an_assertion_names_are_read_from_its_document() -> None:
    assert named_types_of("terraform", [from_assertion(_password_check(), "local")]) == NAMED


def test_the_types_a_rule_written_by_hand_names_are_read_from_its_manifest_entry(tmp_path: Path) -> None:
    source = load_custom_policy(_source(tmp_path, PASSWORD_MANIFEST, PASSWORD_POLICY), _reads)
    (policy,) = source.policies
    assert named_types_of("terraform", [from_custom_policy(policy)]) == NAMED


def test_a_type_no_rule_names_is_left_out_when_it_creates_nothing_outside_the_tool() -> None:
    excluded = _excluded(frozenset())
    assert excluded["random_password.db"] == excluded["random_id.suffix"] == "makes_no_outside_object"


def test_a_resource_of_a_type_a_rule_names_stays_in_scope() -> None:
    """The password stays in scope for the check that names its type. The id, whose type no rule names, does not."""
    excluded = _excluded(NAMED)
    assert "random_password.db" not in excluded
    assert excluded["random_id.suffix"] == "makes_no_outside_object"


def test_the_named_types_of_a_stage_with_no_rules_are_none() -> None:
    assert named_types_of("terraform", []) == frozenset()
