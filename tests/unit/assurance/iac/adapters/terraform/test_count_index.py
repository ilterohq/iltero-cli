"""Settings paired with ``count.index``: the numbers of instances decide whether the pairing can be trusted."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from iltero.assurance.iac.adapters.terraform.plan import load_plan
from tests.unit.assurance.iac.adapters.terraform.test_matches import (
    BLOCK,
    MARKER,
    NAMED,
    A,
    B,
    _change,
    _links,
    _read,
    _refs,
    _setting,
)

BY_COUNT = {"references": [A, "count.index"]}


def _counted(address: str, number: int, **change: Any) -> list[dict[str, Any]]:
    return [_change(f"{address}[{at}]", {"bucket": None}, **change) for at in range(number)]


def _with_a_module(
    tmp_path: Path, changes: list[dict[str, Any]], call: dict[str, Any], *configured: dict[str, Any]
) -> dict[str, list[Any]]:
    """How certain each link is, per resource, in a plan that calls the module ``m``."""
    document = {
        "format_version": "1.2",
        "terraform_version": "1.14.0",
        "planned_values": {"root_module": {}},
        "resource_changes": changes,
        "configuration": {"root_module": {"resources": list(configured), "module_calls": {"m": call}}},
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return {address: [match for _, match, _ in found] for address, found in _links(load_plan(path)).items()}


@pytest.mark.parametrize(("buckets", "settings"), [(2, 1), (3, 2), (2, 3)])
def test_a_counter_between_different_numbers_of_instances_shows_none_of_them(
    tmp_path: Path, buckets: int, settings: int
) -> None:
    changes = [*_counted(A, buckets), *_counted(f"{BLOCK}.s", settings)]
    links = _links(_read(tmp_path, changes, NAMED[0], _setting(BY_COUNT)))
    every = [("configures", MARKER, ["bucket"])] * settings
    assert links == {f"{A}[{at}]": every for at in range(buckets)}


def test_the_only_bucket_is_shown_whatever_the_number_of_settings(tmp_path: Path) -> None:
    changes = [*_counted(A, 1), *_counted(f"{BLOCK}.s", 3)]
    links = _links(_read(tmp_path, changes, NAMED[0], _setting(BY_COUNT)))
    assert links == {f"{A}[0]": [("configures", "instance", ["bucket"])] * 3}


def test_a_deposed_object_is_not_counted(tmp_path: Path) -> None:
    gone: dict[str, Any] = {"before": {"arn": "x"}, "action": "delete"}
    deposed = {**_change(f"{A}[2]", None, **gone), "deposed": "00000001"}
    changes = [_change(f"{address}[{at}]", None, **gone) for address in (A, f"{BLOCK}.s") for at in range(2)]
    links = _links(_read(tmp_path, [*changes, deposed], NAMED[0], _setting(BY_COUNT)))
    assert links == {f"{A}[{at}]": [("configures", "inferred_instance", ["bucket"])] for at in range(2)}


def test_a_key_pairs_settings_with_buckets_whatever_their_numbers(tmp_path: Path) -> None:
    changes = [_change(each, {"bucket": None}) for each in (f'{A}["x"]', f'{A}["y"]', f'{BLOCK}.s["x"]')]
    links = _links(_read(tmp_path, changes, NAMED[0], _setting({"references": [A, "each.key"]})))
    assert links == {f'{A}["x"]': [("configures", "inferred_instance", ["bucket"])]}


def test_the_numbers_are_the_ones_after_the_change_and_before_it_for_a_removed_setting(tmp_path: Path) -> None:
    kept: dict[str, Any] = {"before": {"arn": "x"}, "action": "no-op"}
    gone: dict[str, Any] = {"before": {"arn": "x"}, "action": "delete"}
    settings = [*_counted(f"{BLOCK}.s", 2, **kept), _change(f"{BLOCK}.s[2]", None, **gone)]
    # Three buckets with three settings become two buckets with two settings.
    changes = [*_counted(A, 2, **kept), _change(f"{A}[2]", None, **gone), *settings]
    links = _links(_read(tmp_path, changes, NAMED[0], _setting(BY_COUNT)))
    assert links == {f"{A}[{at}]": [("configures", "inferred_instance", ["bucket"])] for at in range(3)}
    # The three buckets stay, so the numbers differ for the two settings that stay.
    links = _links(_read(tmp_path, [*_counted(A, 3, **kept), *settings], NAMED[0], _setting(BY_COUNT)))
    assert [match for _, match, _ in links[f"{A}[0]"]] == [MARKER, MARKER]
    assert [match for _, match, _ in links[f"{A}[2]"]] == [MARKER, MARKER, "inferred_instance"]


def test_the_numbers_are_counted_within_one_instance_of_the_module(tmp_path: Path) -> None:
    changes = []
    for key, buckets, settings in (("x", 2, 2), ("y", 3, 1)):
        module = f'module.m["{key}"]'
        placed = [*_counted(f"{module}.{A}", buckets), *_counted(f"{module}.{BLOCK}.s", settings)]
        changes += [{**each, "module_address": module} for each in placed]
    found = _with_a_module(tmp_path, changes, {"module": {"resources": [NAMED[0], _setting(BY_COUNT)]}})
    assert found == {
        **{f'module.m["x"].{A}[{at}]': ["inferred_instance"] for at in range(2)},
        **{f'module.m["y"].{A}[{at}]': [MARKER] for at in range(3)},
    }


@pytest.mark.parametrize(("buckets", "expected"), [(2, ["inferred_instance"]), (3, [MARKER, MARKER])])
def test_a_counter_of_a_module_call_is_compared_with_the_number_of_module_instances(
    tmp_path: Path, buckets: int, expected: list[Any]
) -> None:
    """``module "m" { count = 2, name = aws_s3_bucket.a[count.index].id }``."""
    placed = [
        {**_change(f"module.m[{at}].{BLOCK}.s", {"bucket": None}), "module_address": f"module.m[{at}]"}
        for at in range(2)
    ]
    inside = {"resources": [_setting({"references": ["var.name"]})]}
    call = {"expressions": {"name": BY_COUNT}, "module": inside}
    found = _with_a_module(tmp_path, [*_counted(A, buckets), *placed], call, NAMED[0])
    assert found[f"{A}[0]"] == expected


def test_uncertain_links_never_take_the_copies_of_a_certain_one(tmp_path: Path) -> None:
    """Many settings that can be of many buckets are listed before the one setting of the last bucket."""
    text = {"bucket": None, "note": "x" * 400}
    changes = [*_counted(A, 21), *(_change(f"{BLOCK}.s[{at}]", text) for at in range(20))]
    changes += [_change(B, {"bucket": None}), _change(f"{BLOCK}.z", text)]
    own = {"address": f"{BLOCK}.z", "expressions": {"bucket": _refs("b")}}
    reading = _read(tmp_path, changes, *NAMED, _setting(BY_COUNT), own)
    assert reading.observation["related_copies_omitted"] > 0
    (last,) = next(each for each in reading.observation["resources"] if each["address"] == B)["related"]
    assert last["tool_data"]["match"] == "instance"
    assert last["resource"]["after"]["note"] == "x" * 400
