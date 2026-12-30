"""A local run names its plan by the digest of the copy its record keeps, so a reader works out the same
digest from the kept file. A run the server opened names it by a digest keyed with the run's key."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from iltero_schemas.canonical import redacted_plan_digest_of_kept
from iltero_schemas.redaction.iac.plan import redacted_plan_digest

from iltero.assurance.iac.context.plan import plan_facts
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS, DigestRule
from iltero.config.schema import RedactionConfig
from iltero.core.exceptions import InvalidInputError
from tests.conftest import TERRAFORM, TERRAFORM_FIXTURES
from tests.plan_digests import served_digests

# Every plan fixture a stage reads: the plan stage's, and the plans the post-deploy fixtures applied.
PLANS = sorted(
    str(path.relative_to(TERRAFORM_FIXTURES))
    for path in (*TERRAFORM_FIXTURES.glob("plan-*.json"), *TERRAFORM_FIXTURES.glob("apply/*.plan.json"))
)
POLICIES = {
    "the default policy": policy_from_config(None),
    "a policy that hides paths": policy_from_config(
        RedactionConfig(additional_paths=["tags", "name"], exempt_paths=[])
    ),
}


@pytest.mark.parametrize("policy", POLICIES, ids=list(POLICIES))
@pytest.mark.parametrize("name", PLANS)
def test_a_tool_run_s_plan_digest_is_the_contract_s_digest_of_the_raw_plan_under_the_policy(
    name: str, policy: str
) -> None:
    """The CLI's own redaction and the contract's agree on every fixture, so an auditor holding the raw plan and the
    record's policy works out the same digest."""
    path = TERRAFORM_FIXTURES / name
    facts = plan_facts(
        TERRAFORM.read_plan(path), TERRAFORM, POLICIES[policy], digests=TOOL_RUN_DIGESTS, saved_plan=None
    )
    raw = json.loads(path.read_bytes())
    assert facts.digest.value == redacted_plan_digest("terraform", raw, POLICIES[policy])
    assert facts.digest.value == redacted_plan_digest_of_kept("terraform", facts.kept_copy.tree)
    assert (facts.digest.version, facts.digest.tool) == ("redacted-1", "terraform")


def test_the_two_redactions_agree_when_a_sensitive_string_is_copied_where_the_tool_did_not_mark_it(
    tmp_path: Path,
) -> None:
    raw = json.loads((TERRAFORM_FIXTURES / "plan-create.json").read_bytes())
    change = next(
        entry["change"] for entry in raw["resource_changes"] if isinstance(entry["change"].get("after"), dict)
    )
    change["after"]["copied_note"] = "fixture-smtp-login-not-real"
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    policy = policy_from_config(None)
    facts = plan_facts(TERRAFORM.read_plan(path), TERRAFORM, policy, digests=TOOL_RUN_DIGESTS, saved_plan=None)
    assert "fixture-smtp-login-not-real" not in json.dumps(facts.kept_copy.tree)
    assert facts.digest.value == redacted_plan_digest("terraform", raw, policy)


def test_a_tool_run_s_plan_digest_does_not_change_with_a_hidden_value(tmp_path: Path) -> None:
    """Two plans that differ only in a value the tool marks sensitive have one digest in a local run."""
    raw = json.loads((TERRAFORM_FIXTURES / "plan-create.json").read_bytes())
    other = json.loads(json.dumps(raw).replace("fixture-smtp-login-not-real", "another-login-not-real"))
    assert other != raw
    changed = tmp_path / "plan.json"
    changed.write_text(json.dumps(other), encoding="utf-8")
    policy = policy_from_config(None)

    def digest_of(path: Path, rule: DigestRule) -> str:
        reading = TERRAFORM.read_plan(path)
        return plan_facts(reading, TERRAFORM, policy, digests=rule, saved_plan=None).digest.value

    original = TERRAFORM_FIXTURES / "plan-create.json"
    assert digest_of(original, TOOL_RUN_DIGESTS) == digest_of(changed, TOOL_RUN_DIGESTS)
    # A run the server opened keys the plan as the tool wrote it, so the hidden value takes part.
    assert digest_of(original, served_digests()) != digest_of(changed, served_digests())


def test_a_server_run_s_plan_digest_is_keyed_with_the_run_s_key() -> None:
    facts = plan_facts(
        TERRAFORM.read_plan(TERRAFORM_FIXTURES / "plan-create.json"),
        TERRAFORM,
        policy_from_config(None),
        digests=served_digests(),
        saved_plan=None,
    )
    assert facts.digest.value.startswith("hmac-sha256:") and (facts.digest.version, facts.digest.tool) == (
        "1",
        "terraform",
    )


def test_a_plan_value_with_no_canonical_form_is_refused_naming_the_file(tmp_path: Path) -> None:
    """A plan is named by a digest of its canonical form, so the reader refuses a value that has none (exit 5), naming
    the file, before any stage redacts or digests it."""
    raw = json.loads((TERRAFORM_FIXTURES / "plan-create.json").read_bytes())
    change = next(
        entry["change"] for entry in raw["resource_changes"] if isinstance(entry["change"].get("after"), dict)
    )
    change["after"]["too_large"] = 2**64
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(InvalidInputError, match="no canonical form") as raised:
        TERRAFORM.read_plan(path)
    # The message names the file. A message masks the user's name in a path, so the test reads the file's own name.
    assert f"{path.name}: A value has no canonical form" in str(raised.value)
