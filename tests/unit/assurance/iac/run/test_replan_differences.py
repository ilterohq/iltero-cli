"""Comparing a re-plan with the checked plan by the resources each would act on."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from iltero_schemas.models.common.redaction import RedactedMarker, RedactionPolicyDocument
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY, REUSE_MIN_CHARS, policy_from_document
from iltero_schemas.redaction.iac.plan import redact_plan

from iltero.assurance.iac.run import replan_differences as replan_module
from iltero.assurance.iac.run.replan_differences import replan_differences
from tests.data.replan_differences.plans import CASES_FILE, plan_of

CASES: list[dict[str, Any]] = json.loads(CASES_FILE.read_text(encoding="utf-8"))["cases"]
MOVE = plan_of({"raw": "plan_move.json", "set": {}, "remove": []})


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_replan_differences_gives_what_each_case_names(case: dict[str, Any]) -> None:
    policy = policy_from_document(RedactionPolicyDocument.model_validate(case["policy"]))
    evaluated, replan = plan_of(case["evaluated_plan"]), plan_of(case["replan"])
    if "refused" in case:
        with pytest.raises(ValueError) as refused:
            replan_differences(case["tool"], evaluated, replan, policy)
        assert str(refused.value) == case["refused"]
        return
    found = replan_differences(case["tool"], evaluated, replan, policy)
    assert [d.model_dump(mode="json", by_alias=True) for d in found.differences] == case["differences"]
    assert (found.evaluated_plan_resources, found.replan_resources) == (
        case["evaluated_plan_resources"],
        case["replan_resources"],
    )
    assert (found.evaluated_plan_timestamp, found.replan_timestamp) == (
        case["evaluated_plan_timestamp"],
        case["replan_timestamp"],
    )


def test_an_address_holding_a_sensitive_string_is_the_marker_and_no_value_is_kept() -> None:
    replan = copy.deepcopy(MOVE)
    replan["resource_changes"][4]["change"]["actions"] = ["delete", "create"]
    replan["variables"] = {"secret": {"value": "terraform_data.settings"}}
    replan["configuration"] = {"root_module": {"variables": {"secret": {"sensitive": True}}}}
    found = replan_differences("terraform", MOVE, replan, BUILT_IN_REDACTION_POLICY)
    (difference,) = found.differences
    assert isinstance(difference.address, RedactedMarker) and difference.address.reason == "sensitive_value_reuse"
    assert "terraform_data.settings" not in json.dumps(difference.model_dump(mode="json", by_alias=True))


def test_a_comparison_says_nothing_about_attribute_values() -> None:
    replan = copy.deepcopy(MOVE)
    replan["resource_changes"][4]["change"]["after"] = {"input": "another value entirely"}
    assert replan_differences("terraform", MOVE, replan, BUILT_IN_REDACTION_POLICY).differences == ()


def test_a_sensitive_string_shorter_than_the_reuse_rule_reads_marks_no_address() -> None:
    replan = copy.deepcopy(MOVE)
    replan["resource_changes"][4]["change"]["actions"] = ["delete", "create"]
    replan["variables"] = {"short": {"value": "data"}}
    replan["configuration"] = {"root_module": {"variables": {"short": {"sensitive": True}}}}
    assert len("data") < REUSE_MIN_CHARS
    (difference,) = replan_differences("terraform", MOVE, replan, BUILT_IN_REDACTION_POLICY).differences
    assert difference.address == "terraform_data.settings"


@pytest.mark.parametrize("hidden", ["the whole list", "one resource change"])
def test_a_marker_above_the_address_stands_for_it(monkeypatch: pytest.MonkeyPatch, hidden: str) -> None:
    """Where a redacted plan hides the resource change list, or one resource change, whole, its marker names the
    address, and nothing but a refusal escapes."""
    marker = {"__redacted": True, "reason": "deny_key", "present": True, "type": "object"}
    real = redact_plan

    def hiding(tool: Any, plan: Any, policy: Any) -> Any:
        result = real(tool, plan, policy)
        if plan is replan:
            if hidden == "the whole list":
                result.tree["resource_changes"] = marker
            else:
                result.tree["resource_changes"][4] = marker
        return result

    replan = copy.deepcopy(MOVE)
    replan["resource_changes"][4]["change"]["actions"] = ["delete", "create"]
    monkeypatch.setattr(replan_module, "redact_plan", hiding)
    (difference,) = replan_differences("terraform", MOVE, replan, BUILT_IN_REDACTION_POLICY).differences
    assert difference.address == RedactedMarker.model_validate(marker) and difference.difference == "actions_changed"


def test_hidden_addresses_that_tie_keep_the_order_the_replan_lists_them_in(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two hidden addresses added by the re-plan, listed in reverse address order, stay in that order."""
    evaluated = {"timestamp": "2026-09-22T13:00:00Z", "resource_changes": []}
    replan = {
        "timestamp": "2026-09-22T13:00:00Z",
        "resource_changes": [
            {"address": f"terraform_data.{name}", "mode": "managed", "change": {"actions": ["create"]}}
            for name in ("b", "a")
        ],
    }
    real = redact_plan

    def hiding(tool: Any, plan: Any, policy: Any) -> Any:
        result = real(tool, plan, policy)
        if plan is replan:
            for position, kind in enumerate(("string", "object")):
                marker = {"__redacted": True, "reason": "deny_key", "present": True, "type": kind}
                result.tree["resource_changes"][position]["address"] = marker
        return result

    monkeypatch.setattr(replan_module, "redact_plan", hiding)
    found = replan_differences("terraform", evaluated, replan, BUILT_IN_REDACTION_POLICY).differences
    assert [(d.difference, d.deposed_key) for d in found] == [("added", None), ("added", None)]
    assert [getattr(d.address, "type", None) for d in found] == ["string", "object"]
