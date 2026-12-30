"""Which drifted resources differ only by empty tags: real readings of an untagged AWS resource, and edits of them."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.redaction.common.planted_markers import MARKER_KEYS

from iltero.assurance.iac.adapters.terraform import refresh
from iltero.assurance.iac.adapters.terraform.empty_tags import differs_only_by_empty_tags
from iltero.assurance.iac.adapters.terraform.refresh import load_refresh_plan
from iltero.core.exceptions import InvalidInputError
from tests.conftest import TERRAFORM_FIXTURES

READINGS = TERRAFORM_FIXTURES / "refresh-tags"
_ADDRESS = "aws_iam_policy.p"


def _entry() -> dict[str, Any]:
    (entry,) = json.loads((READINGS / "untagged.refresh-1.json").read_bytes())["resource_drift"]
    assert isinstance(entry, dict)
    return entry


@pytest.mark.parametrize("name", ["untagged.refresh-1.json", "untagged.refresh-2.json"])
def test_an_untagged_resource_nobody_changed_is_kept_apart_and_is_no_difference(name: str) -> None:
    reading = load_refresh_plan(READINGS / name)
    assert (reading.differences, reading.empty_tags_only) == ((), (_ADDRESS,))


@pytest.mark.parametrize("name", ["tagged-by-hand.refresh-1.json", "tagged-by-hand.refresh-2.json"])
def test_a_tag_added_outside_terraform_is_a_change(name: str) -> None:
    reading = load_refresh_plan(READINGS / name)
    assert (reading.differences, reading.empty_tags_only) == (((_ADDRESS, "changed"),), ())


def _both(key: str, before: Any, after: Any) -> Callable[[dict[str, Any]], None]:
    def edit(entry: dict[str, Any]) -> None:
        entry["change"]["before"][key], entry["change"]["after"][key] = before, after

    return edit


def _change(**values: Any) -> Callable[[dict[str, Any]], None]:
    return lambda entry: entry["change"].update(values)


def _top(**values: Any) -> Callable[[dict[str, Any]], None]:
    return lambda entry: entry.update(values)


def _no_tags_before(entry: dict[str, Any]) -> None:
    del entry["change"]["before"]["tags"]


def _no_path_after(entry: dict[str, Any]) -> None:
    del entry["change"]["after"]["path"]


@pytest.mark.parametrize(
    "edit",
    [
        pytest.param(_both("path", "/", "/other/"), id="another-value-differs"),
        pytest.param(_no_path_after, id="a-value-is-gone"),
        pytest.param(_both("attachment_count", 1, True), id="a-number-reads-as-true"),
        pytest.param(_both("attachment_count", 1, 1.0), id="a-whole-number-reads-as-a-fraction"),
        pytest.param(_both("list", [1, 2], [2, 1]), id="a-list-in-another-order"),
        pytest.param(_both("tags", None, []), id="tags-read-as-a-list"),
        pytest.param(_both("tags", None, {"a": "b"}), id="tags-read-with-a-value"),
        pytest.param(_both("tags", {}, None), id="empty-tags-read-as-not-set"),
        pytest.param(_both("tags", {"a": "b"}, {}), id="a-tag-was-removed"),
        pytest.param(_no_tags_before, id="the-state-holds-no-tags-key"),
        pytest.param(_both("tags_all", None, {}), id="tags-all-differs-too"),
        pytest.param(_change(after_unknown={"path": True}), id="a-value-is-unknown"),
        pytest.param(_change(after_unknown=True), id="every-value-is-unknown"),
        pytest.param(_change(after_sensitive={"policy": True}), id="a-value-became-sensitive"),
        pytest.param(_change(before_identity={"arn": "a"}, after_identity={"arn": "b"}), id="another-identity"),
        pytest.param(_change(after_identity={"arn": "a"}), id="an-identity-appeared"),
        pytest.param(_change(importing={"id": "a"}), id="a-change-key-the-rule-does-not-know"),
        pytest.param(_change(before=None), id="no-value-before"),
        pytest.param(_top(previous_address="aws_iam_policy.old"), id="the-resource-moved"),
        pytest.param(_top(deposed="0123abcd"), id="a-deposed-object"),
        pytest.param(_top(provider_name="registry.terraform.io/acme/aws"), id="another-provider"),
        pytest.param(_top(provider_name=None), id="no-provider"),
        *(
            pytest.param(_both("policy", {key: "hidden"}, {key: "hidden"}), id=f"a-hidden-value-{key}")
            for key in sorted(MARKER_KEYS)
        ),
    ],
)
def test_a_resource_with_anything_else_about_it_counts_as_changed(edit: Callable[[dict[str, Any]], None]) -> None:
    entry = _entry()
    assert differs_only_by_empty_tags(entry)
    edited = copy.deepcopy(entry)
    edit(edited)
    assert not differs_only_by_empty_tags(edited)


@pytest.mark.parametrize(
    "edit",
    [
        pytest.param(_change(before_identity={"arn": "a"}, after_identity={"arn": "a"}), id="the-same-identity"),
        pytest.param(
            _change(before_sensitive={"policy": True}, after_sensitive={"policy": True, "tags": {}}),
            id="the-same-sensitive-values",
        ),
        pytest.param(_top(index="a", module_address="module.m"), id="in-a-module"),
        pytest.param(_top(provider_name="registry.opentofu.org/hashicorp/aws"), id="from-the-opentofu-registry"),
    ],
)
def test_what_does_not_say_a_value_differs_leaves_the_resource_apart(edit: Callable[[dict[str, Any]], None]) -> None:
    entry = _entry()
    edit(entry)
    assert differs_only_by_empty_tags(entry)


def test_a_deleted_resource_is_never_kept_apart(tmp_path: Path) -> None:
    document = json.loads((READINGS / "untagged.refresh-1.json").read_bytes())
    document["resource_drift"][0]["change"].update(actions=["delete"])
    path = tmp_path / "reading.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    reading = load_refresh_plan(path)
    assert (reading.differences, reading.empty_tags_only) == (((_ADDRESS, "deleted"),), ())


def test_the_limit_on_drifted_resources_counts_those_with_empty_tags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(refresh, "MAX_RESOURCES", 1)
    document = json.loads((READINGS / "untagged.refresh-1.json").read_bytes())
    document["resource_drift"].append(document["resource_drift"][0] | {"address": "aws_iam_policy.other"})
    path = tmp_path / "reading.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(InvalidInputError, match="more than 1 drifted resources"):
        load_refresh_plan(path)


def test_one_address_listed_twice_is_refused_when_both_differ_only_by_empty_tags(tmp_path: Path) -> None:
    document = json.loads((READINGS / "untagged.refresh-1.json").read_bytes())
    document["resource_drift"] *= 2
    path = tmp_path / "reading.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(InvalidInputError, match="This is a second drift entry for one address"):
        load_refresh_plan(path)
