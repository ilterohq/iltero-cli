"""The plan profile: which resources are indexed, which are subjects, and what a resource block carries."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, cast

import pytest
from iltero_schemas.canonical import digest_of
from iltero_schemas.categories.common.shipped import RESOURCE_CATEGORIES_DIGEST, SHIPPED_CATEGORY_TABLE
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.iac.deployment import AppliedPlan
from iltero_schemas.models.iac.plan_coverage import plan_exclusions
from iltero_schemas.models.iac.tools.terraform import provider_short_name
from iltero_schemas.models.iac.tools.variants import PLAN_NAMING
from iltero_schemas.redaction.common.apply import Redacted, RedactionReport, redacted_marker

from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.context import plan as plan_module
from iltero.assurance.iac.context.plan import (
    Excluded,
    PlanEntry,
    PlanFacts,
    SavedPlanFile,
    index_plan,
    plan_facts,
    recorded_rules,
    resource_block,
    resource_category,
)
from iltero.assurance.iac.readings import PlanDigest
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.config.schema import RedactionConfig
from iltero.core.exceptions import IntegrityError
from tests.conftest import TERRAFORM
from tests.plan_digests import tool_run_plan_digest

FIXTURES = Path(__file__).resolve().parents[5] / "tests" / "fixtures" / "iac" / "terraform"
AWS = "registry.terraform.io/hashicorp/aws"


# The unknown category, as an index entry holds it.
NOT_REVIEWED = {"__unknown": True, "reason": "resource_type_not_reviewed"}


def _resource(address: str, action: str = "create", **overrides: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "address": address,
        "module": None,
        "mode": "managed",
        "type": address.split(".")[0],
        "name": address.split(".")[1],
        "provider": AWS,
        "deposed": None,
        "action": action,
        "before": None,
        "after": {"name": "x"},
        "related": [],
        "tool_data": {"tool": "terraform", "provider_source": AWS},
    }
    entry.update(overrides)
    return entry


def _facts(*resources: dict[str, Any]) -> PlanFacts:
    tree = {
        "format_version": "1.2",
        "terraform_version": "1.14.0",
        "complete": True,
        "applyable": True,
        "resources": list(resources),
    }
    report = RedactionReport(
        policy={}, subject={"kind": "observation", "digest": digest_of(tree)}, redacted=[], unknown=[], exempted=[]
    )
    digest = PlanDigest("sha256:" + "0" * 64, "1", "terraform")
    return PlanFacts(
        Redacted(tree, report),
        digest,
        None,
        TERRAFORM,
        Redacted(_as_tool_plan(resources), report),
        RESOURCE_CATEGORIES_DIGEST,
    )


def _as_tool_plan(resources: tuple[dict[str, Any], ...]) -> dict[str, Any]:
    """The tool's own plan these observation resources come from, as far as what is left out depends on it."""
    naming = PLAN_NAMING["terraform"]
    changes = [
        {
            **{field: resource.get(name) for name, field in naming.fields.items()},
            "mode": resource.get("mode"),
            "deposed": resource.get("deposed"),
        }
        for resource in resources
    ]
    return {"resource_changes": changes, "configuration": {"root_module": {}}}


def test_plan_facts_redacts_the_observation_once_and_names_its_digest() -> None:
    outcome = load_plan(FIXTURES / "plan-create.json")
    facts = plan_facts(
        outcome,
        TERRAFORM,
        policy_from_config(None),
        digests=TOOL_RUN_DIGESTS,
        saved_plan=SavedPlanFile("sha256:" + "b" * 64, "tfplan"),
    )
    assert facts.observation.report.subject == {"kind": "observation", "digest": facts.context_digest}
    assert facts.context_digest == digest_of(facts.tree)
    assert facts.digest == tool_run_plan_digest(outcome)
    assert facts.artifact_digest == "sha256:" + "b" * 64
    assert facts.resources[0]["after"]["password"]["__redacted"] is True


def test_a_path_the_project_hides_is_hidden_in_the_identity_an_import_names(tmp_path: Path) -> None:
    """The input of a check hides the value as the kept plan does, and keeps the rest of the identity."""
    document = json.loads((FIXTURES / "plan-create.json").read_text(encoding="utf-8"))
    identity = {"account_ref": "value-to-hide", "region": "eu-west-1"}
    document["resource_changes"][0]["change"]["importing"] = {"identity": identity}
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps(document), encoding="utf-8")
    policy = policy_from_config(RedactionConfig(additional_paths=["account_ref"], exempt_paths=[]))
    facts = plan_facts(load_plan(plan), TERRAFORM, policy, digests=TOOL_RUN_DIGESTS, saved_plan=None)
    hidden = {"account_ref": redacted_marker("configured_path", "value-to-hide"), "region": "eu-west-1"}
    entry = next(entry for entry in index_plan(facts, frozenset()).entries if entry.position == 0)
    assert resource_block(facts, entry)["tool_data"]["importing"] == {"identity": hidden}
    assert facts.redacted_plan["resource_changes"][0]["change"]["importing"] == {"identity": hidden}


def test_the_plans_digest_is_the_one_shape_every_part_carries() -> None:
    """The context's plan, the record's plan and the applied plan all take these four fields from here."""
    bare = _facts()
    assert bare.digests() == {
        "digest": "sha256:" + "0" * 64,
        "digest_version": "1",
        "artifact_digest": None,
        "artifact_digest_source": "not_provided",
    }
    binary = PlanFacts(
        bare.observation,
        bare.digest,
        SavedPlanFile("sha256:" + "b" * 64, "tfplan"),
        bare.iac_tool,
        bare.kept_copy,
        bare.resource_categories_digest,
    )
    assert binary.digests()["artifact_digest_source"] == "saved_plan"
    AppliedPlan.model_validate(bare.digests())
    AppliedPlan.model_validate(binary.digests())


@pytest.mark.parametrize(
    ("source", "short"),
    [
        (AWS, "aws"),
        ("terraform.io/builtin/terraform", "terraform"),
        # A source without its host and namespace (an old Terraform's plan) names no provider the contract knows.
        ("hashicorp/aws", None),
        ("aws", None),
        (None, None),
    ],
)
def test_the_provider_short_name_is_the_last_segment(source: str | None, short: str | None) -> None:
    assert provider_short_name(source) == short


def test_every_managed_resource_is_indexed_in_plan_order() -> None:
    index = index_plan(
        _facts(_resource("aws_vpc.main", "no-op"), _resource("aws_subnet.a", module="module.net")), frozenset()
    )
    assert index.entries == [
        PlanEntry(0, "aws_vpc.main", "aws", "aws_vpc", NOT_REVIEWED, "no-op", None),
        PlanEntry(1, "aws_subnet.a", "aws", "aws_subnet", NOT_REVIEWED, "create", "module.net"),
    ]
    assert index.excluded == []
    assert index.entries[1].index_entry() == {
        "id": "aws_subnet.a",
        "provider": "aws",
        "type": "aws_subnet",
        "category": NOT_REVIEWED,
        "action": "create",
        "module": "module.net",
    }


def test_a_type_the_contract_s_table_names_has_its_neutral_category() -> None:
    assert resource_category(SHIPPED_CATEGORY_TABLE, "terraform", "aws", "aws_db_instance") == "rds_instance"


def test_a_type_the_table_does_not_name_has_the_unknown_category() -> None:
    """A check that selects resources by category is then undecided for it, never skipped."""
    assert resource_category(SHIPPED_CATEGORY_TABLE, "terraform", "aws", "aws_vpc") == NOT_REVIEWED
    assert resource_category(SHIPPED_CATEGORY_TABLE, "terraform", "aws", None) == NOT_REVIEWED


def test_a_type_reviewed_as_in_no_category_is_uncategorized() -> None:
    types = SHIPPED_CATEGORY_TABLE.uncategorized_types["terraform"]["aws"]
    assert resource_category(SHIPPED_CATEGORY_TABLE, "terraform", "aws", min(types)) == "uncategorized"


def test_a_checked_plan_is_written_with_this_releases_resource_categories() -> None:
    assert _facts(_resource("aws_vpc.main")).resource_categories_digest == RESOURCE_CATEGORIES_DIGEST


def test_a_provider_with_no_categories_gives_no_category() -> None:
    assert resource_category(SHIPPED_CATEGORY_TABLE, "terraform", "random", "random_id") is None


def test_a_provider_name_with_a_hyphen_is_written_as_it_is() -> None:
    resource = _resource("google_compute_instance.a") | {"provider": "registry.terraform.io/hashicorp/google-beta"}
    (entry,) = index_plan(_facts(resource), frozenset()).entries
    # The provider has no list of categories, so the resource has none.
    assert (entry.provider, entry.category) == ("google-beta", None)


def test_a_provider_name_the_contract_cannot_hold_is_listed_as_unnameable() -> None:
    resource = _resource("aws_vpc.main") | {"provider": "registry.terraform.io/acme/Not_A_Name"}
    index = index_plan(_facts(resource), frozenset())
    assert index.entries == [] and [item.reason for item in index.excluded] == ["identity_unnameable"]


def test_the_change_lists_what_changes_the_subjects_what_will_exist_and_the_removed_the_rest() -> None:
    index = index_plan(
        _facts(
            _resource("aws_vpc.main", "no-op"),
            _resource("aws_subnet.a", "update"),
            _resource("aws_subnet.b", "delete"),
            _resource("aws_subnet.c", "forget"),
            _resource("aws_subnet.d", "replace"),
        ),
        frozenset(),
    )
    ids = ["aws_vpc.main", "aws_subnet.a", "aws_subnet.b", "aws_subnet.c", "aws_subnet.d"]
    assert [entry.id for entry in index.entries] == ids
    assert [entry.id for entry in index.changed] == ids[1:]
    assert [entry.id for entry in index.subjects] == ["aws_vpc.main", "aws_subnet.a", "aws_subnet.d"]
    assert [entry.id for entry in index.removed] == ["aws_subnet.b", "aws_subnet.c"]
    assert index.excluded == []


def test_data_sources_and_deposed_objects_are_never_indexed() -> None:
    index = index_plan(
        _facts(
            _resource("data.aws_ami.x", "read", mode="data"),
            _resource("aws_instance.web", "delete", deposed="8f4b2c1a"),
            _resource("aws_instance.web", "create"),
        ),
        frozenset(),
    )
    assert [entry.id for entry in index.entries] == ["aws_instance.web"]
    assert index.excluded == [Excluded(0, "data.aws_ami.x", "not_managed"), Excluded(1, "aws_instance.web", "deposed")]


@pytest.mark.parametrize("field", ["address", "type", "provider", "module"])
def test_a_resource_whose_identity_was_hidden_cannot_be_named(field: str) -> None:
    hidden = _resource("aws_instance.web")
    hidden[field] = redacted_marker("sensitive_value_reuse", "x")
    index = index_plan(_facts(hidden), frozenset())
    assert index.entries == []
    assert index.excluded == [Excluded(0, None if field == "address" else "aws_instance.web", "identity_redacted")]
    assert index.excluded[0].as_dict()["reason"] == "identity_redacted"


@pytest.mark.parametrize(
    ("field", "value"),
    [("address", "a" * 2049), ("address", "aws_x.y\n"), ("type", "t" * 257), ("module", ""), ("provider", "p\x00")],
)
def test_a_resource_whose_identity_does_not_fit_the_contract_cannot_be_named(field: str, value: str) -> None:
    resource = _resource("aws_instance.web")
    resource[field] = value
    index = index_plan(_facts(resource), frozenset())
    assert index.entries == []
    assert index.excluded[0].reason == "identity_unnameable"


@pytest.mark.parametrize("value", [5, {}, {"__redacted": True}])
def test_a_kept_plan_naming_a_resource_by_neither_text_nor_a_marker_fails_its_integrity_check(value: object) -> None:
    """Only a plan changed after its stage kept it holds such a value, so reading it back is an integrity failure."""
    resource = _resource("aws_instance.web")
    resource["type"] = value
    with pytest.raises(IntegrityError, match="The kept plan names a resource by a value"):
        index_plan(_facts(resource), frozenset())


@pytest.mark.parametrize("fixture", sorted(FIXTURES.rglob("*plan*.json")), ids=lambda path: path.name)
def test_each_resource_is_left_out_for_the_reason_the_contract_gives_its_entry_in_the_raw_plan(fixture: Path) -> None:
    """The CLI decides from the plan it keeps, redacted. A reader decides from the raw plan. Both must agree."""
    raw = json.loads(fixture.read_bytes())
    index = index_plan(
        plan_facts(
            TERRAFORM.read_plan(fixture), TERRAFORM, policy_from_config(None), digests=TOOL_RUN_DIGESTS, saved_plan=None
        ),
        frozenset(),
    )
    expected = plan_exclusions("terraform", raw, frozenset())
    assert [(entry.plan_index, entry.reason) for entry in index.excluded] == [
        (entry.plan_index, entry.reason) for entry in expected
    ]


@pytest.mark.parametrize("field", [("name",), ("tool_data", "action_reason"), ("tool_data", "previous_address")])
def test_a_hidden_descriptive_field_keeps_the_resource_a_subject(field: tuple[str, ...]) -> None:
    resource = _resource("aws_instance.web")
    holder = resource
    for key in field[:-1]:
        holder = holder[key]
    holder[field[-1]] = redacted_marker("sensitive_value_reuse", "x")
    index = index_plan(_facts(resource), frozenset())
    assert [entry.id for entry in index.subjects] == ["aws_instance.web"]
    block = resource_block(_facts(resource), index.entries[0])
    for key in field:
        block = block[key]
    assert block["__redacted"] is True


def test_a_hidden_data_source_address_is_reported_hidden_not_echoed() -> None:
    resource = _resource("data.aws_ami.x", "read", mode="data")
    resource["address"] = redacted_marker("sensitive_value_reuse", "x")
    assert index_plan(_facts(resource), frozenset()).excluded == [Excluded(0, None, "identity_redacted")]


def test_the_resource_block_carries_the_contract_fields_and_nothing_else() -> None:
    tool_data = {"tool": "terraform", "provider_source": AWS, "importing": {"id": "i"}}
    facts = _facts(_resource("aws_s3_bucket.logs", related=[{"address": "a.b"}], tool_data=tool_data))
    block = resource_block(facts, index_plan(facts, frozenset()).entries[0])
    assert block == {
        "id": "aws_s3_bucket.logs",
        "provider": "aws",
        "type": "aws_s3_bucket",
        "category": "s3_bucket",
        "name": "logs",
        "module": None,
        "action": "create",
        "before": None,
        "after": {"name": "x"},
        "related": [{"address": "a.b"}],
        "tool_data": tool_data,
    }
    assert "mode" not in block and "deposed" not in block


@pytest.mark.parametrize(
    "provider",
    [None, "registry.terraform.io/acme/" + "a" * 33],
    ids=["no-provider", "longer-than-the-contract-allows"],
)
def test_a_managed_resource_without_a_provider_name_the_contract_can_hold_is_excluded(provider: str | None) -> None:
    index = index_plan(_facts(_resource("aws_vpc.main") | {"provider": provider}), frozenset())
    assert index.entries == [] and [item.reason for item in index.excluded] == ["identity_unnameable"]


def test_a_kept_plan_naming_another_resource_than_the_plan_s_facts_fails_its_integrity_check() -> None:
    """The two are read from one list of resources. A different text address means one changed after it was kept."""
    facts = _facts(_resource("data.aws_ami.x", "read", mode="data"))
    kept = copy.deepcopy(facts.redacted_plan)
    kept["resource_changes"][0]["address"] = "data.aws_ami.y"
    moved = PlanFacts(
        facts.observation,
        facts.digest,
        None,
        TERRAFORM,
        Redacted(kept, facts.kept_copy.report),
        facts.resource_categories_digest,
    )
    with pytest.raises(IntegrityError, match="name different resources at position 0"):
        index_plan(moved, frozenset())


def test_a_recorded_stage_that_did_not_keep_a_rule_s_document_gives_no_rules(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without the document, nobody knows which resource types the rule kept in scope."""
    monkeypatch.setattr(plan_module, "stage_targets", lambda _car, _stage, _files: ([], [3]))
    with pytest.raises(IntegrityError, match="does not hold the document of an assertion the plan stage evaluated"):
        recorded_rules(cast(CAR, None), Stage.PLAN, cast(KeptFiles, None))
