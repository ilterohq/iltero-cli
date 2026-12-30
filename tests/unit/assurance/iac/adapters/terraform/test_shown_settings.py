"""Settings whose name reads like a credential's: a public word stays readable, anything else stays hidden."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.adapters.terraform.values_after_apply import load_values_after_apply
from iltero.assurance.iac.context.plan import PlanFacts, plan_facts
from iltero.assurance.iac.context.settling import redacted_values
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.config.schema import RedactionConfig
from tests.conftest import TERRAFORM

POLICY = policy_from_config(None)
SENSITIVE_TOKENS = {"metadata_options": [{"http_tokens": True}]}
AWS = "registry.terraform.io/hashicorp/aws"


def _values(word: str) -> dict[str, Any]:
    return {"metadata_options": [{"http_tokens": word}]}


def _change(resource_type: str, before: Any, after: Any, sensitive: Any) -> dict[str, Any]:
    return {
        "address": f"{resource_type}.a",
        "mode": "managed",
        "type": resource_type,
        "name": "a",
        "provider_name": AWS,
        "change": {
            "actions": ["update"],
            "before": before,
            "after": after,
            "after_unknown": {},
            "before_sensitive": {},
            "after_sensitive": sensitive,
        },
    }


def _facts(folder: Path, before: str, after: str, sensitive: Any, policy: RedactionPolicy = POLICY) -> PlanFacts:
    """A plan that changes a machine from ``before`` to ``after``, and the subnet its code refers to."""
    machine = {
        "address": "aws_instance.a",
        "mode": "managed",
        "type": "aws_instance",
        "name": "a",
        "expressions": {"subnet_id": {"references": ["aws_subnet.a.id", "aws_subnet.a"]}},
    }
    subnet = {"address": "aws_subnet.a", "mode": "managed", "type": "aws_subnet", "name": "a"}
    plan = {
        "format_version": "1.2",
        "planned_values": {},
        "resource_changes": [
            _change("aws_instance", _values(before), _values(after), sensitive),
            _change("aws_subnet", {}, {}, {}),
        ],
        "configuration": {"root_module": {"resources": [machine, subnet]}},
    }
    path = folder / "plan.json"
    path.write_text(json.dumps(plan), encoding="utf-8")
    return plan_facts(load_plan(path), TERRAFORM, policy, digests=TOOL_RUN_DIGESTS, saved_plan=None)


def _tokens(values: dict[str, Any]) -> Any:
    return values["metadata_options"][0]["http_tokens"]


def _everywhere(facts: PlanFacts, side: str) -> list[Any]:
    """The setting on ``side`` of the change: in the machine, in the copy its subnet carries, and in the kept plan."""
    machine, subnet = facts.resources
    kept = facts.redacted_plan["resource_changes"][0]["change"]
    return [_tokens(each[side]) for each in (machine, subnet["related"][0]["resource"], kept)]


def test_a_public_word_is_shown_before_and_after_the_change_and_in_every_copy(tmp_path: Path) -> None:
    facts = _facts(tmp_path, "optional", "required", {})
    assert _everywhere(facts, "before") == ["optional"] * 3
    assert _everywhere(facts, "after") == ["required"] * 3


def test_any_other_text_stays_hidden(tmp_path: Path) -> None:
    facts = _facts(tmp_path, "optional", "a-token-of-someone", {})
    assert all(value["__redacted"] is True for value in _everywhere(facts, "after"))
    assert "a-token-of-someone" not in json.dumps([facts.tree, facts.redacted_plan])


def test_a_public_word_terraform_marks_sensitive_stays_hidden(tmp_path: Path) -> None:
    facts = _facts(tmp_path, "optional", "required", SENSITIVE_TOKENS)
    assert all(value["__redacted"] is True for value in _everywhere(facts, "after"))


def test_a_public_word_the_project_hides_stays_hidden(tmp_path: Path) -> None:
    hiding = RedactionConfig(additional_paths=["metadata_options[*].http_tokens"], exempt_paths=[])
    facts = _facts(tmp_path, "optional", "required", {}, policy_from_config(hiding))
    assert all(value["__redacted"] is True for value in _everywhere(facts, "after"))


def _after_the_apply(folder: Path, sensitive: Any) -> Any:
    resource = {
        "address": "aws_instance.a",
        "mode": "managed",
        "type": "aws_instance",
        "name": "a",
        "provider_name": AWS,
        "values": _values("required"),
        "sensitive_values": sensitive,
    }
    state = {
        "format_version": "1.0",
        "terraform_version": "1.14.0",
        "values": {"root_module": {"resources": [resource]}},
    }
    path = folder / "state.json"
    path.write_text(json.dumps(state), encoding="utf-8")
    values, _ = redacted_values(load_values_after_apply(path, ["aws_instance.a"]), POLICY)
    return _tokens(values["aws_instance.a"])


def test_a_public_word_is_shown_in_the_values_after_the_apply_unless_it_is_marked_sensitive(tmp_path: Path) -> None:
    assert _after_the_apply(tmp_path, {}) == "required"
    assert _after_the_apply(tmp_path, SENSITIVE_TOKENS)["__redacted"] is True
