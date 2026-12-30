"""The Terraform plan adapter: the real fixture (modules with for_each, count, a nested module) and edge cases."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.redaction.common.marks import Mark
from iltero_schemas.redaction.common.paths import dotted

from iltero.assurance.iac.adapters.terraform.name import TOOL_NAME
from iltero.assurance.iac.adapters.terraform.plan import MAX_PLAN_BYTES, load_plan
from iltero.assurance.iac.context.plan import plan_facts
from iltero.assurance.iac.readings import PlanReading
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.core.exceptions import InvalidInputError
from tests.conftest import TERRAFORM, TERRAFORM_FIXTURES

FIXTURE = TERRAFORM_FIXTURES / "plan-create.json"
TOPIC = 'module.notify["primary"].aws_sns_topic.alerts'
TOPIC_POLICY = 'module.notify["primary"].aws_sns_topic_policy.alerts'
QUEUE = 'module.notify["primary"].module.dlq.aws_sqs_queue.this'


@pytest.fixture(scope="module")
def outcome() -> PlanReading:
    return load_plan(FIXTURE)


@pytest.fixture(scope="module")
def by_address(outcome: PlanReading) -> dict[str, dict[str, Any]]:
    return {r["address"]: r for r in outcome.observation["resources"]}


def _write(tmp_path: Path, document: Any, name: str = "plan.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _plan(**overrides: Any) -> dict[str, Any]:
    document: dict[str, Any] = {
        "format_version": "1.2",
        "planned_values": {"root_module": {}},
        "configuration": {"root_module": {}},
        "resource_changes": [],
    }
    document.update(overrides)
    return document


def _change(address: str, kind: str, actions: list[str], after: dict[str, Any] | None = None) -> dict[str, Any]:
    module = address.rsplit(".", 2)[0] if address.startswith("module.") else None
    return {
        "address": address,
        "module_address": module,
        "mode": "managed",
        "type": kind,
        "name": address.split(".")[-1],
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "change": {
            "actions": actions,
            "before": None,
            "after": after or {},
            "after_unknown": {},
            "after_sensitive": {},
        },
    }


def _related(resource: dict[str, Any]) -> list[tuple[str, str]]:
    return [(e["address"], e["relation"]) for e in resource["related"]]


def _via(resource: dict[str, Any]) -> list[tuple[str, str, list[str]]]:
    return [(e["address"], e["tool_data"]["match"], e["via"]) for e in resource["related"]]


def test_the_real_plan_is_read_resource_by_resource(outcome: PlanReading) -> None:
    observation = outcome.observation
    resources = observation["resources"]
    assert len(resources) == 20 and {r["action"] for r in resources} == {"create"}
    assert resources[0]["address"] == "aws_db_instance.payments" and resources[0]["before"] is None
    assert resources[0]["after"]["storage_encrypted"] is True
    assert observation["format_version"] == "1.2" and observation["tool_version"] == "1.14.0"
    assert observation["complete"] is True and observation["applyable"] is True
    assert observation["terraform_checks"] == [] and observation["unresolved_references"] == []
    assert observation["deferred_changes"] == 0 and resources[0]["tool_data"]["replace_paths"] is None
    assert observation["related_copies_omitted"] == 0
    assert outcome.source_digest == "sha256:" + hashlib.sha256(FIXTURE.read_bytes()).hexdigest()
    assert "fixture-smtp-login-not-real" in outcome.sensitive_values
    assert repr(outcome) == "PlanReading(resources=20)"


def test_the_reading_names_terraform_as_its_tool(outcome: PlanReading) -> None:
    assert outcome.tool == TOOL_NAME


def test_count_and_for_each_instances_keep_their_index_and_module(by_address: dict[str, dict[str, Any]]) -> None:
    assert by_address["aws_subnet.private[1]"]["module"] is None
    assert by_address['aws_iam_user.ci["audit"]']["name"] == "ci"
    assert by_address[TOPIC]["module"] == 'module.notify["primary"]'
    assert by_address[QUEUE]["module"] == 'module.notify["primary"].module.dlq'
    assert by_address[QUEUE]["after"]["name"] == "payments-alerts-eu-west-1-dlq"


def test_related_resources_come_from_configuration_references(by_address: dict[str, dict[str, Any]]) -> None:
    bucket = by_address["aws_s3_bucket.logs"]
    assert _via(bucket) == [
        ("aws_s3_bucket_public_access_block.logs", "instance", ["bucket"]),
        (TOPIC, "instance", ["display_name"]),  # through the module input ``bucket_id``
        (TOPIC.replace("primary", "secondary"), "instance", ["display_name"]),
    ]
    assert bucket["related"][0]["relation"] == "configures" and bucket["related"][1]["relation"] == "targets"
    copy = bucket["related"][0]["resource"]
    assert copy["after"]["block_public_acls"] is True and set(copy) == {"address", "type", "action", "before", "after"}
    assert _via(by_address["aws_kms_key.payments"]) == [("aws_db_instance.payments", "instance", ["kms_key_id"])]
    assert by_address["aws_db_instance.payments"]["related"] == []


def test_count_instances_all_relate_to_what_they_reference(by_address: dict[str, dict[str, Any]]) -> None:
    assert _related(by_address["aws_vpc.main"]) == [
        ("aws_subnet.private[0]", "targets"),
        ("aws_subnet.private[1]", "targets"),
    ]


def test_for_each_over_another_resource_pairs_each_key_with_its_own_instance(
    by_address: dict[str, dict[str, Any]],
) -> None:
    for key in ("audit", "deploy"):
        assert _via(by_address[f'aws_iam_user.ci["{key}"]']) == [
            (f'aws_iam_access_key.ci["{key}"]', "instance", ["for_each", "user"])
        ]


def test_module_instances_relate_only_within_their_own_instance(by_address: dict[str, dict[str, Any]]) -> None:
    assert _related(by_address[TOPIC]) == [(TOPIC_POLICY, "configures")]
    assert _related(by_address[TOPIC.replace("primary", "secondary")]) == [
        (TOPIC_POLICY.replace("primary", "secondary"), "configures")
    ]
    assert by_address[QUEUE]["related"] == []


def test_marks_follow_terraforms_own_flags_including_embedded_copies(outcome: PlanReading) -> None:
    marks = {dotted(m.path): m.reason for m in outcome.marks}
    assert marks["resources[0].after.password"] == "declared_sensitive"
    assert marks["resources[0].after.kms_key_id"] == "known_after_deploy"
    assert marks["resources[14].after.tags.login"] == "declared_sensitive"
    assert "resources[14].after.tags_all.login" not in marks  # the provider copies the tag without the mark
    assert "resources[9].after.ingress[0].cidr_blocks[0]" not in marks  # flagged false by Terraform
    assert marks["resources[6].related[0].resource.after.password"] == "declared_sensitive"
    assert marks["resources[7].related[0].resource.after.bucket"] == "known_after_deploy"
    assert marks["resources[7].related[1].resource.after.tags.login"] == "declared_sensitive"


def test_only_terraforms_own_sensitive_flags_are_declared_by_the_tool(outcome: PlanReading) -> None:
    for mark in (*outcome.marks, *outcome.document_marks):
        # A fixed value in a flagged argument is hidden for that reason, but not read as a sensitive string.
        if mark.declared_sensitive:
            assert mark.reason == "declared_sensitive"
    assert {mark.reason for mark in outcome.document_marks if not mark.declared_sensitive} >= {
        "known_after_deploy",
        "provider_configuration",
        "configuration_value",
    }


def test_anchors_name_every_place_resource_values_start(outcome: PlanReading) -> None:
    assert ("resources", 0, "after") in outcome.anchors
    assert ("resources", 6, "related", 0, "resource", "before") in outcome.anchors
    assert ("resource_changes", 14, "change", "after") in outcome.document_anchors
    assert ("planned_values", "root_module", "child_modules", 0, "resources", 0, "values") in outcome.document_anchors


def test_document_marks_cover_every_place_the_plan_flags_a_value(outcome: PlanReading) -> None:
    marks = {dotted(m.path): m.reason for m in outcome.document_marks}
    assert marks["resource_changes[0].change.after.password"] == "declared_sensitive"
    assert marks["resource_changes[0].change.after.kms_key_id"] == "known_after_deploy"
    assert marks["planned_values.root_module.resources[0].values.password"] == "declared_sensitive"
    assert marks["planned_values.root_module.child_modules[0].resources[0].values.tags.login"] == "declared_sensitive"
    assert marks["variables.db_password.value"] == "declared_sensitive"
    assert marks["output_changes.connection.after"] == "declared_sensitive"
    assert marks["prior_state.values.outputs.connection.value"] == "declared_sensitive"
    configuration = "configuration.root_module"
    assert marks[f"{configuration}.variables.db_password.default"] == "declared_sensitive"
    assert marks[f"{configuration}.outputs.connection.expression"] == "declared_sensitive"
    assert marks[f"{configuration}.module_calls.notify.expressions.smtp_login"] == "declared_sensitive"
    assert marks["configuration.provider_config.aws.expressions.secret_key"] == "provider_configuration"
    assert marks["configuration.provider_config.aws.expressions.region"] == "provider_configuration"
    assert marks[f"{configuration}.resources[0].expressions.tags.constant_value"] == "configuration_value"
    # What an argument refers to stays visible, so a resource it configures is still found.
    for referring in (
        f"{configuration}.resources[0].expressions.password",
        f"{configuration}.module_calls.notify.module.resources[0].expressions.tags",
    ):
        assert not any(path == referring or path.startswith(f"{referring}.") for path in marks)


def test_actions_are_named_and_unknown_ones_refused(tmp_path: Path) -> None:
    document = _plan(
        resource_changes=[
            _change("aws_x.a", "aws_x", ["delete", "create"]),
            _change("aws_x.b", "aws_x", ["no-op"]),
            _change("data.aws_y.c", "aws_y", ["read"]),
        ]
    )
    document["resource_changes"].append(_change("aws_x.d", "aws_x", ["create", "forget"]))
    resources = load_plan(_write(tmp_path, document)).observation["resources"]
    assert [r["action"] for r in resources] == ["replace", "no-op", "read", "replace"]
    for bad in (["explode"], [1], "create"):
        document["resource_changes"][0]["change"]["actions"] = bad
        with pytest.raises(
            InvalidInputError, match=r"resource_changes\[0\]: The CLI does not recognize these change actions"
        ) as info:
            load_plan(_write(tmp_path, document))
        assert "explode" not in str(info.value)


def test_a_deposed_instance_is_carried_but_never_a_reference_target(tmp_path: Path) -> None:
    live = _change("aws_x.a", "aws_x", ["create"])
    deposed = _change("aws_x.a", "aws_x", ["delete"]) | {
        "deposed": "abc123",
        "action_reason": "replace_because_tainted",
    }
    user = _change("aws_x_user.u", "aws_x_user", ["create"])
    configuration = {
        "root_module": {
            "resources": [
                {"address": "aws_x.a"},
                {"address": "aws_x_user.u", "expressions": {"ref": {"references": ["aws_x.a"]}}},
            ]
        }
    }
    resources = load_plan(_write(tmp_path, _plan(resource_changes=[live, deposed, user], configuration=configuration)))
    observation = resources.observation["resources"]
    assert (
        observation[1]["deposed"] == "abc123"
        and observation[1]["tool_data"]["action_reason"] == "replace_because_tainted"
    )
    assert _related(observation[0]) == [("aws_x_user.u", "configures")] and observation[1]["related"] == []


def test_references_to_a_resource_outside_the_plan_are_reported(tmp_path: Path) -> None:
    resource = {"address": "aws_x.a", "expressions": {"r": {"references": ["aws_y.gone.id", "var.v", "data.d.x"]}}}
    document = _plan(
        resource_changes=[_change("aws_x.a", "aws_x", ["create"])],
        configuration={"root_module": {"resources": [resource]}},
    )
    observation = load_plan(_write(tmp_path, document)).observation
    assert observation["unresolved_references"] == [{"address": "aws_x.a", "reference": "aws_y.gone"}]


def test_deferred_changes_are_counted_and_their_flags_marked(tmp_path: Path) -> None:
    deferred = {"reason": "instance_count_unknown", "resource_change": _change("aws_x.later", "aws_x", ["create"])}
    deferred["resource_change"]["change"]["after_sensitive"] = {"password": True}
    document = _plan(complete=False, deferred_changes=[deferred])
    outcome = load_plan(_write(tmp_path, document))
    assert outcome.observation["deferred_changes"] == 1 and outcome.observation["complete"] is False
    marks = {dotted(m.path): m.reason for m in outcome.document_marks}
    assert marks["deferred_changes[0].resource_change.change.after.password"] == "declared_sensitive"
    assert ("deferred_changes", 0, "resource_change", "change", "after") in outcome.document_anchors


def test_action_invocations_and_unknown_outputs_are_marked(tmp_path: Path) -> None:
    document = _plan(
        action_invocations=[
            {
                "address": "action.aws_lambda_invoke.a",
                "config_values": {"payload": "p"},
                "config_sensitive": {"payload": True},
                "config_unknown": {"arn": True},
            }
        ],
        output_changes={
            "vpc": {
                "actions": ["create"],
                "before": None,
                "after_unknown": True,
                "before_sensitive": False,
                "after_sensitive": False,
            }
        },
    )
    marks = {dotted(m.path): m.reason for m in load_plan(_write(tmp_path, document)).document_marks}
    assert marks["action_invocations[0].config_values.payload"] == "declared_sensitive"
    assert marks["action_invocations[0].config_values.arn"] == "known_after_deploy"
    assert marks["output_changes.vpc.after"] == "known_after_deploy"


def test_related_copies_past_the_budget_are_named_but_not_copied(tmp_path: Path) -> None:
    big = _change("aws_x.big", "aws_x", ["create"], after={"blob": "x" * 4000})
    targets = [_change(f"aws_y.t{n}", "aws_y", ["create"]) for n in range(3)]
    configuration = {
        "root_module": {
            "resources": [
                {"address": "aws_x.big", "expressions": {"r": {"references": [f"aws_y.t{n}" for n in range(3)]}}}
            ]
            + [{"address": f"aws_y.t{n}"} for n in range(3)]
        }
    }
    document = _plan(resource_changes=[big, *targets], configuration=configuration)
    outcome = load_plan(_write(tmp_path, document))
    entries = [t["related"][0] for t in outcome.observation["resources"][1:]]
    copied = [entry["resource"] is not None for entry in entries]
    assert copied == [True, True, False]  # the file is ~4.5 KB: two 4 KB copies fit the double budget, not three
    assert entries[2]["address"] == "aws_x.big" and entries[2]["via"] == ["r"]
    assert outcome.observation["related_copies_omitted"] == 1
    assert not any(
        "related" in m.path and m.path[m.path.index("related") + 1] == 0 for m in outcome.marks if m.path[1] == 3
    )


def test_unknown_values_absent_from_after_are_still_marked(tmp_path: Path) -> None:
    change = _change("aws_x.a", "aws_x", ["create"], after={"name": "n"})
    change["change"]["after_unknown"] = {"arn": True, "nested": {"id": True}}
    outcome = load_plan(_write(tmp_path, _plan(resource_changes=[change])))
    assert Mark(("resources", 0, "after", "arn"), "known_after_deploy", declared_sensitive=False) in outcome.marks
    assert (
        Mark(("resources", 0, "after", "nested", "id"), "known_after_deploy", declared_sensitive=False) in outcome.marks
    )


def test_an_empty_plan_has_no_resources(tmp_path: Path) -> None:
    document = {"format_version": "1.2", "planned_values": {"root_module": {}}, "configuration": {"root_module": {}}}
    observation = load_plan(_write(tmp_path, document)).observation
    assert observation["resources"] == [] and observation["complete"] is None


def test_a_state_file_is_not_a_plan(tmp_path: Path) -> None:
    state = {"format_version": "1.0", "terraform_version": "1.14.0", "values": {"root_module": {"resources": []}}}
    with pytest.raises(InvalidInputError, match="missing planned_values, configuration"):
        load_plan(_write(tmp_path, state))


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ([], "top level must be a JSON object"),
        ({}, "missing format_version"),
        (_plan(format_version="2.0"), "not supported"),
        (_plan(format_version=1), "not supported"),
        (_plan(errored=True), "reported this plan as errored"),
        (_plan(resource_changes={}), "must be a list"),
        (_plan(resource_changes=["x"]), "not a resource change"),
        (_plan(resource_changes=[{"address": "a", "change": []}]), "not a resource change"),
    ],
)
def test_malformed_plans_are_input_errors_naming_the_file(tmp_path: Path, document: Any, message: str) -> None:
    with pytest.raises(InvalidInputError, match=message):
        load_plan(_write(tmp_path, document))


def test_unreadable_files_are_input_errors(tmp_path: Path) -> None:
    cases = {
        "broken.json": (b"{not json", "not valid JSON"),
        "binary.json": (b"\xff\xfe", "not UTF-8"),
        "deep.json": (b'{"a":' + b"[" * 300 + b"]" * 300 + b"}", "nested deeper than"),
        "deeper.json": (b"[" * 100000 + b"]" * 100000, "nested too deep"),
        "nan.json": (b'{"format_version": "1.2", "x": NaN}', "NaN and Infinity are not JSON"),
        "shapes.json": (
            json.dumps(
                _plan(output_changes=[1], resource_drift=[{"change": "x"}], configuration={"root_module": []})
            ).encode(),
            "",  # wrong-shaped sections are read as absent, never a crash
        ),
        "big.json": (b"{" + b" " * MAX_PLAN_BYTES + b"}", "larger than"),
        "reserved.json": (json.dumps(_plan(x={"__redacted": True})).encode(), "reserved for redaction markers"),
    }
    for name, (data, message) in cases.items():
        path = tmp_path / name
        path.write_bytes(data)
        if not message:
            assert load_plan(path).observation["resources"] == []
            continue
        with pytest.raises(InvalidInputError, match=message):
            load_plan(path)


@pytest.mark.parametrize("field", ["type", "provider_name", "module_address", "name", "previous_address", "deposed"])
def test_a_naming_field_that_is_not_a_string_is_invalid_input(tmp_path: Path, field: str) -> None:
    change = _change("aws_vpc.main", "aws_vpc", ["create"], {})
    change[field] = {"not": "a string"}
    with pytest.raises(InvalidInputError, match=rf"resource_changes\[0\]\.{field}: This value is not a string"):
        load_plan(_write(tmp_path, _plan(resource_changes=[change])))


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("terraform_version", 1.14, "The terraform_version value is not a string"),
        ("complete", "yes", "The complete value is not a boolean"),
    ],
)
def test_a_plan_level_field_of_the_wrong_type_is_invalid_input(
    tmp_path: Path, field: str, value: Any, message: str
) -> None:
    with pytest.raises(InvalidInputError, match=message):
        load_plan(_write(tmp_path, _plan(**{field: value})))


def test_each_change_names_the_operations_its_actions_run() -> None:
    """A real change of every kind: the operations sit beside the resources, in the same order."""
    outcome = load_plan(FIXTURE.parent / "plan-move.json")
    by_address = {
        resource["address"]: operations
        for resource, operations in zip(outcome.observation["resources"], outcome.operations, strict=True)
    }
    kinds = {tuple(c["change"]["actions"]): c["address"] for c in outcome.document["resource_changes"]}
    assert by_address[kinds[("delete", "create")]] == ("create", "delete")
    assert by_address[kinds[("update",)]] == ("update",)
    assert by_address[kinds[("delete",)]] == ("delete",)
    assert by_address[kinds[("forget",)]] == ()
    assert by_address[kinds[("no-op",)]] == ()


def test_a_replacement_that_only_forgets_its_old_object_runs_only_a_create(tmp_path: Path) -> None:
    """Terraform plans it as a replace and logs it as one: this is where the difference is kept."""
    plan = _plan(resource_changes=[_change("aws_s3_bucket.b", "aws_s3_bucket", ["create", "forget"])])
    outcome = load_plan(_write(tmp_path, plan))
    assert outcome.observation["resources"][0]["action"] == "replace"
    assert outcome.operations == (("create",),)


_CHECK_MESSAGE = "the bucket name my-secret-bucket-1234 is taken"
_CONFIGURATION_WITH_NAMES = {
    "root_module": {
        "module_calls": {"secrets": {"source": "./m", "module": {"resources": []}}},
        "variables": {"token": {"default": "plain"}},
    }
}


def test_the_text_of_a_failed_check_is_hidden_in_what_the_plan_stage_keeps(tmp_path: Path) -> None:
    checks = [
        {
            "address": {"kind": "var", "name": "x", "to_display": "var.x"},
            "status": "fail",
            "instances": [
                {"address": {"to_display": "var.x"}, "status": "fail", "problems": [{"message": _CHECK_MESSAGE}]}
            ],
        }
    ]
    outcome = load_plan(_write(tmp_path, _plan(checks=checks)))
    facts = plan_facts(outcome, TERRAFORM, policy_from_config(None), digests=TOOL_RUN_DIGESTS, saved_plan=None)
    kept = facts.observation.tree["terraform_checks"][0]["instances"][0]["problems"][0]["message"]
    assert kept != _CHECK_MESSAGE and kept["__redacted"] is True
    assert _CHECK_MESSAGE not in json.dumps(facts.observation.tree)
    assert _CHECK_MESSAGE not in json.dumps(facts.kept_copy.tree)


def test_the_names_an_author_chose_are_kept_with_the_plan_for_redaction(tmp_path: Path) -> None:
    outcome = load_plan(_write(tmp_path, _plan(configuration=_CONFIGURATION_WITH_NAMES)))
    assert ("configuration", "root_module", "module_calls", "secrets") in outcome.document_names
    assert ("configuration", "root_module", "variables", "token") in outcome.document_names
    facts = plan_facts(outcome, TERRAFORM, policy_from_config(None), digests=TOOL_RUN_DIGESTS, saved_plan=None)
    calls = facts.kept_copy.tree["configuration"]["root_module"]["module_calls"]
    assert calls["secrets"]["source"] == "./m"


@pytest.mark.parametrize("checks", ["failed", {"status": "fail"}, 3])
def test_a_plan_whose_checks_are_not_a_list_is_refused_naming_the_file(tmp_path: Path, checks: Any) -> None:
    with pytest.raises(InvalidInputError, match=r"plan\.json: The checks value must be a list"):
        load_plan(_write(tmp_path, _plan(checks=checks)))
