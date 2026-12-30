"""When a resource in a plan counts as configuring another, and when it only refers to it."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from iltero.assurance.iac.adapters.terraform.plan import load_plan

BUCKET, BLOCK = "aws_s3_bucket", "aws_s3_bucket_public_access_block"
MINE, OTHER = {"references": [f"{BUCKET}.mine"]}, {"references": [f"{BUCKET}.other"]}
A_NAME = {"constant_value": "example-other"}


def _create(address: str, module: str | None = None) -> dict[str, Any]:
    flags = {"after_unknown": {}, "before_sensitive": False, "after_sensitive": {}}
    kind, name = address.split(".")[-2:]
    return {
        "address": address,
        "module_address": module,
        "mode": "managed",
        "type": kind,
        "name": name,
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "change": {"actions": ["create"], "before": None, "after": {}, **flags},
    }


def _related(
    tmp_path: Path, changes: list[dict[str, Any]], root: dict[str, Any]
) -> dict[str, list[tuple[str, str, list[str]]]]:
    """Per resource: each one that refers to it, how it relates to it, and where the reference is written."""
    document = {
        "format_version": "1.2",
        "terraform_version": "1.14.0",
        "planned_values": {"root_module": {}},
        "resource_changes": changes,
        "configuration": {"root_module": root},
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    resources = load_plan(path).observation["resources"]
    return {r["address"]: [(e["address"], e["relation"], e["via"]) for e in r["related"]] for r in resources}


def _relations(tmp_path: Path, changes: list[dict[str, Any]], root: dict[str, Any]) -> dict[str, str]:
    """How the one access block in the plan relates to each bucket."""
    related = _related(tmp_path, changes, root)
    return {address: relation for address, entries in related.items() for _source, relation, _via in entries}


@pytest.mark.parametrize(
    "place",
    [
        {"depends_on": [f"{BUCKET}.other"]},
        {"for_each_expression": OTHER},
        {"count_expression": OTHER},
        {"provisioners": [{"type": "local-exec", "expressions": {"command": OTHER}}]},
    ],
    ids=["depends_on", "for_each", "count", "provisioner"],
)
@pytest.mark.parametrize(
    ("bucket", "expected"),
    [
        (MINE, {f"{BUCKET}.mine": "configures", f"{BUCKET}.other": "targets"}),
        (OTHER, {f"{BUCKET}.other": "configures"}),
        # The plan does not show which bucket a name written as text is. Every bucket the block refers to is then taken
        # as configured.
        (A_NAME, {f"{BUCKET}.other": "configures"}),
    ],
    ids=["names another bucket", "names this bucket", "a name written as text"],
)
def test_a_block_configures_the_bucket_its_argument_names(
    tmp_path: Path, place: dict[str, Any], bucket: dict[str, Any], expected: dict[str, str]
) -> None:
    block = {"address": f"{BLOCK}.s", "expressions": {"bucket": bucket}, **place}
    buckets = [f"{BUCKET}.mine", f"{BUCKET}.other"]
    root = {"resources": [*({"address": address} for address in buckets), block]}
    assert _relations(tmp_path, [_create(address) for address in [*buckets, f"{BLOCK}.s"]], root) == expected


@pytest.mark.parametrize("call", [{"for_each_expression": OTHER}, {"depends_on": [f"{BUCKET}.other"]}])
def test_a_block_for_a_modules_own_bucket_does_not_configure_a_bucket_the_call_names(
    tmp_path: Path, call: dict[str, Any]
) -> None:
    inside = [{"address": f"{BUCKET}.mine"}, {"address": f"{BLOCK}.s", "expressions": {"bucket": MINE}}]
    root = {
        "resources": [{"address": f"{BUCKET}.other"}],
        "module_calls": {"m": {**call, "module": {"resources": inside}}},
    }
    changes = [
        _create(f"{BUCKET}.other"),
        *(_create(f"module.m.{kind}", "module.m") for kind in (f"{BUCKET}.mine", f"{BLOCK}.s")),
    ]
    assert _relations(tmp_path, changes, root) == {
        f"{BUCKET}.other": "targets",
        f"module.m.{BUCKET}.mine": "configures",
    }


LOGGING, ALL_MINE = "aws_s3_bucket_logging", {"references": [f"{BUCKET}.mine"]}
EACH_ID = {"references": ["each.value.id", "each.value"]}


@pytest.mark.parametrize("in_a_module", [False, True], ids=["resource", "module call"])
def test_a_bucket_named_by_each_value_is_configured_beside_another_the_setting_names(
    tmp_path: Path, in_a_module: bool
) -> None:
    """``for_each = aws_s3_bucket.mine``, ``bucket = each.value.id`` and ``target_bucket = aws_s3_bucket.other.id``."""
    buckets = [f'{BUCKET}.mine["a"]', f'{BUCKET}.mine["b"]', f"{BUCKET}.other"]
    named = {"bucket": EACH_ID, "target_bucket": OTHER}
    root: dict[str, Any] = {"resources": [{"address": f"{BUCKET}.mine"}, {"address": f"{BUCKET}.other"}]}
    if in_a_module:
        inside = {name: {"references": [f"var.{name}"]} for name in named}
        module = {"resources": [{"address": f"{LOGGING}.l", "expressions": inside}]}
        root["module_calls"] = {"m": {"for_each_expression": ALL_MINE, "expressions": named, "module": module}}
        settings = [_create(f'module.m["{key}"].{LOGGING}.l', f'module.m["{key}"]') for key in ("a", "b")]
    else:
        root["resources"].append({"address": f"{LOGGING}.l", "for_each_expression": ALL_MINE, "expressions": named})
        settings = [_create(f'{LOGGING}.l["{key}"]') for key in ("a", "b")]
    related = _related(tmp_path, [*(_create(bucket) for bucket in buckets), *settings], root)
    for key, setting in zip(("a", "b"), settings, strict=True):
        ((address, relation, via),) = related[f'{BUCKET}.mine["{key}"]']
        assert (address, relation) == (setting["address"], "configures")
        assert via == ["bucket", "module" if in_a_module else "for_each"]
    assert [via for _address, _relation, via in related[f"{BUCKET}.other"]] == [["target_bucket"]] * 2


def test_a_field_of_each_value_can_name_every_bucket_the_setting_repeats_over(tmp_path: Path) -> None:
    """The plan does not say which bucket ``each.value.target`` is, so both arguments are listed for both buckets."""
    buckets = [f"{BUCKET}.mine", f"{BUCKET}.other"]
    both = {"references": [reference for bucket in buckets for reference in (f"{bucket}.id", bucket)]}
    named = {
        "bucket": {"references": ["each.value.bucket", "each.value"]},
        "target_bucket": {"references": ["each.value.target", "each.value"]},
    }
    setting = {"address": f"{LOGGING}.l", "for_each_expression": both, "expressions": named}
    root = {"resources": [*({"address": bucket} for bucket in buckets), setting]}
    address = f'{LOGGING}.l["app"]'
    related = _related(tmp_path, [_create(name) for name in [*buckets, address]], root)
    assert [related[bucket] for bucket in buckets] == [
        [(address, "configures", ["bucket", "for_each", "target_bucket"])]
    ] * 2


def test_reading_each_value_does_not_make_a_setting_configure_what_it_only_depends_on(tmp_path: Path) -> None:
    buckets = [f"{BUCKET}.mine", f"{BUCKET}.other"]
    named = {"bucket": MINE, "tags": {"references": ["each.value.tags", "each.value"]}}
    setting = {"address": f"{BLOCK}.s", "expressions": named, "depends_on": [f"{BUCKET}.other"]}
    root = {"resources": [*({"address": bucket} for bucket in buckets), setting]}
    changes = [_create(name) for name in [*buckets, f'{BLOCK}.s["a"]']]
    assert _relations(tmp_path, changes, root) == {f"{BUCKET}.mine": "configures", f"{BUCKET}.other": "targets"}
