"""How certain a link between two planned resources is, and what the plan's known names decide."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.common.size_limits import ADDRESS_MAX_LENGTH
from iltero_schemas.models.iac.tools.variants import INFERRED_SETTING_COUNTERS

from iltero.assurance.iac.adapters.terraform import matches, references
from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.readings import PlanReading
from iltero.core.exceptions import InvalidInputError
from tests.conftest import TERRAFORM

BUCKET, BLOCK, VERSIONING = "aws_s3_bucket", "aws_s3_bucket_public_access_block", "aws_s3_bucket_versioning"
# A setting of a bucket that the contract does not link to its bucket by name alone.
LIFECYCLE = "aws_s3_bucket_lifecycle_configuration"
MARKER = {"__unknown": True, "reason": "referenced_resource_not_shown"}
ACTIONS = {"create": ["create"], "delete": ["delete"], "replace": ["delete", "create"], "no-op": ["no-op"]}


def _change(
    address: str, after: dict[str, Any] | None = None, *, before: dict[str, Any] | None = None, **change: Any
) -> dict[str, Any]:
    """A planned resource. A value given as ``None`` in ``after`` is known only after the change."""
    action = change.pop("action", "create")
    known = None if after is None else {key: value for key, value in after.items() if value is not None}
    flags = {
        "after_unknown": {key: True for key, value in (after or {}).items() if value is None},
        "before_sensitive": change.pop("before_sensitive", False),
        "after_sensitive": change.pop("after_sensitive", False),
    }
    kind, name = address.partition("[")[0].split(".")[-2:]
    return {
        "address": address,
        "mode": change.pop("mode", "managed"),
        "type": kind,
        "name": name,
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "change": {"actions": ACTIONS[action], "before": before, "after": known, **flags},
    }


def _read(tmp_path: Path, changes: list[dict[str, Any]], *configured: dict[str, Any]) -> PlanReading:
    document = {
        "format_version": "1.2",
        "terraform_version": "1.14.0",
        "planned_values": {"root_module": {}},
        "resource_changes": changes,
        "configuration": {"root_module": {"resources": list(configured)}},
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return load_plan(path)


def _links(reading: PlanReading) -> dict[str, list[tuple[str, Any, list[str]]]]:
    """Per resource something refers to: each link's relation, how it matched and where it is written."""
    return {
        resource["address"]: [(e["relation"], e["tool_data"]["match"], e["via"]) for e in resource["related"]]
        for resource in reading.observation["resources"]
        if resource["related"]
    }


def _refs(*names: str) -> dict[str, Any]:
    return {"references": [form for name in names for form in (f"{BUCKET}.{name}.id", f"{BUCKET}.{name}")]}


def _setting(bucket: dict[str, Any], kind: str = BLOCK, **places: Any) -> dict[str, Any]:
    return {"address": f"{kind}.s", "expressions": {"bucket": bucket}, **places}


NAMED = [{"address": f"{BUCKET}.a"}, {"address": f"{BUCKET}.b"}]
A, B = f"{BUCKET}.a", f"{BUCKET}.b"
TEXT = {"constant_value": "logs"}


def test_an_argument_that_can_name_two_buckets_shows_neither(tmp_path: Path) -> None:
    changes = [_change(A, {"bucket": None}), _change(B, {"bucket": None}), _change(f"{BLOCK}.s", {"bucket": None})]
    links = _links(_read(tmp_path, changes, *NAMED, _setting(_refs("a", "b"))))
    assert links == {address: [("configures", MARKER, ["bucket"])] for address in (A, B)}


def test_a_known_name_decides_between_two_buckets_an_argument_can_name(tmp_path: Path) -> None:
    changes = [
        _change(A, {"bucket": "logs"}),
        _change(B, {"bucket": "data"}),
        _change(f"{BLOCK}.s", {"bucket": "logs"}),
    ]
    links = _links(_read(tmp_path, changes, *NAMED, _setting(_refs("a", "b"))))
    assert links == {A: [("configures", "instance", ["bucket"])]}


def test_a_known_name_corrects_a_pairing_by_key(tmp_path: Path) -> None:
    """``bucket = aws_s3_bucket.a[count.index + 1].id`` is written in the plan as ``[count.index]``."""
    changes = [
        _change(f"{A}[0]", {"bucket": "zero"}),
        _change(f"{A}[1]", {"bucket": "one"}),
        _change(f"{BLOCK}.s[0]", {"bucket": "one"}),
    ]
    links = _links(_read(tmp_path, changes, NAMED[0], _setting({"references": [A, "count.index"]})))
    assert links == {f"{A}[1]": [("configures", "instance", ["bucket"])]}


def test_a_name_written_as_text_links_the_bucket_that_has_it(tmp_path: Path) -> None:
    changes = [
        _change(A, {"bucket": "logs"}),
        _change(B, {"bucket": "data"}),
        _change(f"{BLOCK}.s", {"bucket": "logs"}),
    ]
    links = _links(_read(tmp_path, changes, *NAMED, _setting(TEXT, depends_on=[B])))
    assert links == {A: [("configures", "instance", ["bucket"])], B: [("targets", "instance", ["depends_on"])]}


def test_a_name_that_several_buckets_have_shows_none_of_them(tmp_path: Path) -> None:
    changes = [_change(each, {"bucket": "logs"}) for each in (A, B, f"{BLOCK}.s")]
    links = _links(_read(tmp_path, changes, *NAMED, _setting(TEXT)))
    assert links == {address: [("configures", MARKER, ["bucket"])] for address in (A, B)}


def test_a_versioning_setting_that_names_its_bucket_as_text_is_linked_to_it(tmp_path: Path) -> None:
    changes = [_change(A, {"bucket": "logs"}), _change(f"{VERSIONING}.s", {"bucket": "logs"})]
    links = _links(_read(tmp_path, changes, NAMED[0], _setting(TEXT, VERSIONING)))
    assert links == {A: [("configures", "instance", ["bucket"])]}


def test_a_name_written_as_text_links_no_data_source_and_no_other_type_of_setting(tmp_path: Path) -> None:
    changes = [
        _change(A, {"bucket": "logs"}, mode="data"),
        _change(B, {"bucket": "data"}),
        _change(f"{BLOCK}.s", {"bucket": "logs"}),
        _change(f"{LIFECYCLE}.s", {"bucket": "data"}),
    ]
    assert _links(_read(tmp_path, changes, *NAMED, _setting(TEXT), _setting(TEXT, LIFECYCLE))) == {}


@pytest.mark.parametrize("sensitive", ["bucket", "setting"])
def test_a_sensitive_name_is_never_compared(tmp_path: Path, sensitive: str) -> None:
    flag = {"after_sensitive": {"bucket": True}}
    changes = [
        _change(A, {"bucket": "logs"}, **(flag if sensitive == "bucket" else {})),
        _change(f"{BLOCK}.s", {"bucket": "logs"}, **(flag if sensitive == "setting" else {})),
    ]
    assert _links(_read(tmp_path, changes, NAMED[0], _setting(TEXT))) == {}
    changes[1] = _change(f"{BLOCK}.s", {"bucket": "other"}, **(flag if sensitive == "setting" else {}))
    links = _links(_read(tmp_path, changes, NAMED[0], _setting(_refs("a"))))
    assert links == {A: [("configures", "instance", ["bucket"])]}


@pytest.mark.parametrize(
    ("held", "of_a", "of_b"),
    [("id-a", "instance", MARKER), ("id-c", MARKER, MARKER), ("id-same", MARKER, MARKER)],
    ids=["the value of one", "the value of neither", "the value of both"],
)
def test_any_other_argument_is_compared_with_the_value_its_reference_reads(
    tmp_path: Path, held: str, of_a: Any, of_b: Any
) -> None:
    ids = ("id-same", "id-same") if held == "id-same" else ("id-a", "id-b")
    changes = [_change(each, {"id": value}) for each, value in zip((A, B), ids, strict=True)]
    changes.append(_change(f"{LIFECYCLE}.s", {"bucket": held}))
    links = _links(_read(tmp_path, changes, *NAMED, _setting(_refs("a", "b"), LIFECYCLE)))
    assert links == {A: [("configures", of_a, ["bucket"])], B: [("configures", of_b, ["bucket"])]}


def test_a_value_made_from_a_bucket_still_names_it_when_the_values_differ(tmp_path: Path) -> None:
    changes = [_change(A, {"id": "logs"}), _change(f"{LIFECYCLE}.s", {"bucket": "logs-copy"})]
    links = _links(_read(tmp_path, changes, NAMED[0], _setting(_refs("a"), LIFECYCLE)))
    assert links == {A: [("configures", "instance", ["bucket"])]}


def test_a_removed_setting_is_judged_by_its_values_before(tmp_path: Path) -> None:
    changes = [
        _change(A, {"bucket": "logs"}, before={"bucket": "logs"}, action="no-op"),
        _change(f"{BLOCK}.s", None, before={"bucket": "logs"}, action="delete"),
    ]
    links = _links(_read(tmp_path, changes, NAMED[0]))
    assert links == {A: [("configures", "instance", ["bucket"])]}


def test_several_arguments_give_the_least_certain_match_and_other_places_do_not_count(tmp_path: Path) -> None:
    changes = [_change(each, {"bucket": None}) for each in (f"{A}[0]", f"{A}[1]", f"{BLOCK}.s[0]", f"{BLOCK}.s[1]")]
    paired = {"references": [A, "count.index"]}
    links = _links(_read(tmp_path, changes, NAMED[0], _setting(paired, depends_on=[A])))
    inferred = [("configures", "inferred_instance", ["bucket", "depends_on"])]
    assert links == {f"{A}[0]": inferred, f"{A}[1]": inferred}
    beside = _setting(paired)
    beside["expressions"]["other"] = {"references": [A]}
    links = _links(_read(tmp_path, changes, NAMED[0], beside))
    assert links[f"{A}[0]"][0] == ("configures", MARKER, ["bucket", "other"])


def test_one_instance_in_the_plan_is_the_only_one_an_index_can_name(tmp_path: Path) -> None:
    changes = [_change(each, {"bucket": None}) for each in (f"{A}[0]", f"{BLOCK}.s[0]")]
    links = _links(_read(tmp_path, changes, NAMED[0], _setting({"references": [A, "count.index"]})))
    assert links == {f"{A}[0]": [("configures", "instance", ["bucket"])]}


def test_a_set_of_two_buckets_does_not_show_which_one_each_key_is(tmp_path: Path) -> None:
    """``for_each = toset([aws_s3_bucket.a.id, aws_s3_bucket.b.id])`` and ``bucket = each.key``."""
    changes = [_change(each, {"bucket": None}) for each in (A, B, f'{BLOCK}.s["x"]')]
    setting = _setting({"references": ["each.key"]}, for_each_expression=_refs("a", "b"))
    links = _links(_read(tmp_path, changes, *NAMED, setting))
    assert links == {address: [("configures", MARKER, ["bucket", "for_each"])] for address in (A, B)}


def test_the_key_used_as_an_index_does_not_read_what_the_setting_repeats_over(tmp_path: Path) -> None:
    """``for_each = {x = aws_s3_bucket.b.id}`` and ``bucket = aws_s3_bucket.a[each.key].id``."""
    changes = [_change(each, {"bucket": None}) for each in (f'{A}["x"]', f'{A}["y"]', B, f'{BLOCK}.s["x"]')]
    setting = _setting({"references": [A, "each.key"]}, for_each_expression=_refs("b"))
    assert _links(_read(tmp_path, changes, *NAMED, setting)) == {
        f'{A}["x"]': [("configures", "inferred_instance", ["bucket"])],
        B: [("targets", "instance", ["for_each"])],
    }


# --- a setting that moves from one bucket to another ------------------------------------------------


def _moving(after: str | None, **change: Any) -> dict[str, Any]:
    before = {"bucket": "logs", "block_public_acls": True}
    return _change(
        f"{BLOCK}.s", {"bucket": after, "block_public_acls": False}, before=before, action="replace", **change
    )


@pytest.mark.parametrize("after", ["data", "elsewhere", None], ids=["to b", "out of the plan", "to an unknown name"])
def test_a_setting_that_moves_away_is_listed_for_the_bucket_it_leaves(tmp_path: Path, after: str | None) -> None:
    changes = [_change(A, {"bucket": "logs"}), _change(B, {"bucket": "data"}), _moving(after)]
    reading = _read(tmp_path, changes, *NAMED, _setting(_refs("b") if after == "data" else TEXT))
    (left,) = reading.observation["resources"][0]["related"]
    assert (left["relation"], left["tool_data"]["match"], left["via"]) == ("configures", "instance", ["bucket"])
    assert left["resource"] == {
        "address": f"{BLOCK}.s",
        "type": BLOCK,
        "action": "replace",
        "before": {"bucket": "logs", "block_public_acls": True},
        "after": None,
    }
    joined = reading.observation["resources"][1]["related"]
    assert [entry["resource"]["after"]["bucket"] for entry in joined] == (["data"] if after == "data" else [])


def test_a_replaced_setting_that_stays_is_listed_once(tmp_path: Path) -> None:
    reading = _read(tmp_path, [_change(A, {"bucket": "logs"}), _moving("logs")], NAMED[0], _setting(_refs("a")))
    ((_relation, match, _via),) = _links(reading)[A]
    assert match == "instance"
    assert reading.observation["resources"][0]["related"][0]["resource"]["after"]["bucket"] == "logs"


def test_a_setting_that_may_stay_is_listed_both_ways(tmp_path: Path) -> None:
    changes = [_change(A, {"bucket": "logs"}), _change(B, {"bucket": None}), _moving(None)]
    links = _links(_read(tmp_path, changes, *NAMED, _setting(_refs("a", "b"))))
    assert links[A] == [("configures", MARKER, ["bucket"]), ("configures", "instance", ["bucket"])]


def test_a_setting_that_leaves_a_name_two_buckets_have_shows_neither(tmp_path: Path) -> None:
    changes = [_change(A, {"bucket": "logs"}), _change(B, {"bucket": "logs"}), _moving("elsewhere")]
    links = _links(_read(tmp_path, changes, *NAMED, _setting(TEXT)))
    assert links == {address: [("configures", MARKER, ["bucket"])] for address in (A, B)}


def test_a_setting_whose_name_before_is_sensitive_is_not_listed_where_it_was(tmp_path: Path) -> None:
    moving = _moving("elsewhere", before_sensitive={"bucket": True})
    assert _links(_read(tmp_path, [_change(A, {"bucket": "logs"}), moving], NAMED[0], _setting(TEXT))) == {}


def test_only_the_values_before_are_marked_in_the_copy_of_a_setting_that_moves_away(tmp_path: Path) -> None:
    flags = {"before_sensitive": {"block_public_acls": True}, "after_sensitive": {"block_public_acls": True}}
    changes = [_change(A, {"bucket": "logs"}), _moving("elsewhere", **flags)]
    reading = _read(tmp_path, changes, NAMED[0], _setting(TEXT))
    copy = ("resources", 0, "related", 0, "resource")
    marked = [mark.path for mark in reading.marks if mark.path[:5] == copy]
    assert marked == [(*copy, "before", "block_public_acls")]


# --- the count of inferred pairings -----------------------------------------------------------------


def test_each_setting_an_argument_pairs_by_inference_is_counted(tmp_path: Path) -> None:
    addresses = [f"{A}[0]", f"{A}[1]", f"{BLOCK}.s[0]", f"{BLOCK}.s[1]", "aws_other.o[0]"]
    changes = [_change(each, {"bucket": None}) for each in addresses]
    paired = {"references": [A, "count.index"]}
    other = {"address": "aws_other.o", "expressions": {"bucket": paired}}
    reading = _read(tmp_path, changes, NAMED[0], _setting(paired), other)
    assert INFERRED_SETTING_COUNTERS[TERRAFORM.name](reading.observation["resources"]) == 2


def test_a_setting_paired_only_by_what_it_repeats_over_is_not_counted(tmp_path: Path) -> None:
    changes = [_change(each, {"bucket": None}) for each in (f'{A}["x"]', f'{A}["y"]', f'{BLOCK}.s["x"]')]
    setting = {"address": f"{BLOCK}.s", "for_each_expression": {"references": [A]}}
    reading = _read(tmp_path, changes, NAMED[0], setting)
    assert _links(reading) == {f'{A}["x"]': [("configures", "inferred_instance", ["for_each"])]}
    assert INFERRED_SETTING_COUNTERS[TERRAFORM.name](reading.observation["resources"]) == 0


def test_a_setting_of_another_bucket_does_not_configure_the_one_its_rule_refers_to(tmp_path: Path) -> None:
    """Its known bucket name decides which bucket it is about, whatever else of it refers to another."""
    kind = "aws_s3_bucket_server_side_encryption_configuration"
    changes = [_change(A, {"bucket": "data"}), _change(f"{kind}.s", {"bucket": "central"})]
    written = {"address": f"{kind}.s", "expressions": {"bucket": {"constant_value": "central"}, "rule": [_refs("a")]}}
    assert _links(_read(tmp_path, changes, NAMED[0], written)) == {A: [("targets", "instance", ["rule"])]}


def test_a_plan_whose_resources_refer_to_each_other_too_often_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(matches, "MAX_LINKS", 8)
    settings = [_change(f"{BLOCK}.s[{at}]", {}) for at in range(3)]
    written = {"address": f"{BLOCK}.s", "depends_on": [A]}

    def buckets(count: int) -> list[dict[str, Any]]:
        return [_change(f"{A}[{at}]", {"bucket": None}) for at in range(count)]

    _read(tmp_path, buckets(2) + settings, NAMED[0], written)
    with pytest.raises(InvalidInputError, match="refer to each other more than 8 times"):
        _read(tmp_path, buckets(3) + settings, NAMED[0], written)


@pytest.mark.parametrize("address", [f"{A}.", "aws_x.[0]y", "[" * 20, "a"])
def test_an_address_that_is_not_one_is_refused(tmp_path: Path, address: str) -> None:
    change = {**_change(A, {}), "address": address}
    with pytest.raises(InvalidInputError, match="not a resource address"):
        _read(tmp_path, [change])


@pytest.mark.parametrize("field", ["address", "module_address"])
def test_an_address_that_is_too_long_is_refused(tmp_path: Path, field: str) -> None:
    change = {**_change(A, {}), field: "[" * (ADDRESS_MAX_LENGTH + 1)}
    with pytest.raises(InvalidInputError, match="An address is longer than"):
        _read(tmp_path, [change])


def test_modules_that_pass_a_value_through_very_many_others_are_refused(tmp_path: Path) -> None:
    calls: dict[str, Any] = {}
    for at in range(400):
        passed = {"references": [f"module.m{at + 1}.out", f"module.m{at + 1}"]}
        inside = {"outputs": {"out": {"expression": {"references": ["var.x"]}}}}
        calls[f"m{at}"] = {"expressions": {"x": passed}, "module": inside}
    document = {
        "format_version": "1.2",
        "planned_values": {},
        "resource_changes": [],
        "configuration": {
            "root_module": {
                "module_calls": calls,
                "resources": [
                    {"address": A, "expressions": {"bucket": {"references": ["module.m0.out", "module.m0"]}}}
                ],
            }
        },
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(InvalidInputError, match="passes values through too many modules"):
        load_plan(path)


CHOICE = "module.central.bucket_id"


@pytest.mark.parametrize("own", ["each.value", "each.key"])
@pytest.mark.parametrize("own_first", [False, True])
def test_a_choice_between_one_bucket_and_what_the_setting_repeats_over_shows_neither(
    tmp_path: Path, own: str, own_first: bool
) -> None:
    """``for_each = {x = aws_s3_bucket.a.id}`` and ``bucket = var.central ? module.central.bucket_id : each.value``."""
    central = f"module.central.{BUCKET}.b"
    other = [CHOICE, "module.central"]
    names = ["var.central", own, *other] if own_first else ["var.central", *other, own]
    document = {
        "format_version": "1.2",
        "terraform_version": "1.14.0",
        "planned_values": {"root_module": {}},
        "resource_changes": [
            _change(A, {"bucket": None}),
            {**_change(central, {"bucket": None}), "module_address": "module.central"},
            _change(f'{BLOCK}.s["x"]', {"bucket": None}),
        ],
        "configuration": {
            "root_module": {
                "resources": [NAMED[0], _setting({"references": names}, for_each_expression=_refs("a"))],
                "module_calls": {
                    "central": {
                        "module": {
                            "resources": [{"address": f"{BUCKET}.b"}],
                            "outputs": {"bucket_id": {"expression": _refs("b")}},
                        }
                    }
                },
            }
        },
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    links = _links(load_plan(path))
    assert links == {
        A: [("configures", MARKER, ["bucket", "for_each"])],
        central: [("configures", MARKER, ["bucket"])],
    }


def test_a_module_reference_that_cannot_be_read_is_refused_naming_the_plan(tmp_path: Path) -> None:
    changes = [_change(each, {"bucket": None}) for each in (A, f"{BLOCK}.s")]
    with pytest.raises(InvalidInputError, match=r"plan\.json: .*module reference that the CLI cannot read"):
        _read(tmp_path, changes, NAMED[0], _setting({"references": ["module.a["]}))


def test_a_plan_whose_references_need_too_many_comparisons_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(matches, "MAX_COMPARISONS", 1)
    changes = [_change(each, {"bucket": None}) for each in (A, f"{BLOCK}.s")]
    with pytest.raises(InvalidInputError, match="too many other resources for the CLI to compare"):
        _read(tmp_path, changes, NAMED[0], _setting(_refs("a")))


def test_a_configuration_whose_arguments_read_too_many_resources_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(references, "MAX_READS", 1)
    changes = [_change(each, {"bucket": None}) for each in (A, B, f"{BLOCK}.s")]
    with pytest.raises(InvalidInputError, match="read more than 1 resources"):
        _read(tmp_path, changes, *NAMED, _setting(_refs("a", "b")))


def test_references_no_planned_resource_answers_count_as_links(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(matches, "MAX_LINKS", 0)
    changes = [_change(f"{BLOCK}.s", {"bucket": None})]
    with pytest.raises(InvalidInputError, match="refer to each other more than 0 times"):
        _read(tmp_path, changes, NAMED[0], _setting(_refs("a")))


def test_a_key_that_reads_a_value_naming_no_resource_makes_no_link(tmp_path: Path) -> None:
    """``for_each = {x = aws_s3_bucket.a.id}``, ``bucket = var.names[each.key]`` and ``target_bucket = each.value``."""
    changes = [_change(each, {"bucket": None}) for each in (A, f'{BLOCK}.s["x"]')]
    setting = {
        "address": f"{BLOCK}.s",
        "expressions": {
            "bucket": {"references": ["var.names", "each.key"]},
            "target_bucket": {"references": ["each.value"]},
        },
        "for_each_expression": _refs("a"),
    }
    assert _links(_read(tmp_path, changes, NAMED[0], setting)) == {
        A: [("configures", "instance", ["for_each", "target_bucket"])]
    }


def test_a_key_no_instance_has_does_not_show_the_only_bucket_an_index_can_name(tmp_path: Path) -> None:
    """``bucket = var.central ? one(aws_s3_bucket.a[*].id) : each.key``, over a set that holds another bucket's name."""
    changes = [_change(each, {"bucket": None}) for each in (f"{A}[0]", B, f'{BLOCK}.s["logs"]')]
    setting = _setting({"references": ["var.central", A, "each.key"]}, for_each_expression=_refs("b"))
    links = _links(_read(tmp_path, changes, *NAMED, setting))
    assert links[f"{A}[0]"] == [("configures", MARKER, ["bucket"])]


def test_a_key_of_the_calling_module_is_not_the_setting_s_own(tmp_path: Path) -> None:
    """The caller passes ``aws_s3_bucket.a[each.key].id``, and ``bucket = var.central ? var.bucket_id : each.key``."""
    inside = f'module.m["x"].{BUCKET}.b'
    setting = f'module.m["x"].{BLOCK}.s["logs"]'
    placed = [
        {**_change(each, {"bucket": None}), "type": kind, "module_address": 'module.m["x"]'}
        for each, kind in ((inside, BUCKET), (setting, BLOCK))
    ]
    names = {"references": ["var.central", "var.bucket_id", "each.key"]}
    document = {
        "format_version": "1.2",
        "terraform_version": "1.14.0",
        "planned_values": {"root_module": {}},
        "resource_changes": [_change(f'{A}["x"]', {"bucket": None}), *placed],
        "configuration": {
            "root_module": {
                "resources": [NAMED[0]],
                "module_calls": {
                    "m": {
                        "expressions": {"bucket_id": {"references": [A, "each.key"]}},
                        "module": {"resources": [NAMED[1], _setting(names, for_each_expression=_refs("b"))]},
                    }
                },
            }
        },
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    links = _links(load_plan(path))
    assert links[f'{A}["x"]'] == [("configures", MARKER, ["bucket"])]
    assert links[inside] == [("configures", MARKER, ["bucket", "for_each"])]


def test_a_key_beside_another_resource_keeps_the_pairing_of_a_setting_that_repeats_over_buckets(tmp_path: Path) -> None:
    """``for_each = aws_s3_bucket.a``, ``bucket = each.value.id`` and a text with a role and ``var.n[each.key]``."""
    role = "aws_iam_role.r"
    changes = [_change(each, {"bucket": None}) for each in (f'{A}["x"]', f'{A}["y"]', role, f'{BLOCK}.s["x"]')]
    setting = {
        "address": f"{BLOCK}.s",
        "expressions": {
            "bucket": {"references": ["each.value.id", "each.value"]},
            "note": {"references": [f"{role}.arn", role, "var.n", "each.key"]},
        },
        "for_each_expression": {"references": [A]},
    }
    links = _links(_read(tmp_path, changes, NAMED[0], {"address": role}, setting))
    assert links[f'{A}["x"]'] == [("configures", "inferred_instance", ["bucket", "for_each"])]
    assert links[role] == [("targets", MARKER, ["note"])]


def test_a_key_made_from_the_names_of_every_bucket_leaves_the_other_choice_unsure(tmp_path: Path) -> None:
    """``for_each = toset([for b in aws_s3_bucket.a : b.bucket])`` and ``bucket = x ? module.m.id : each.key``."""
    central = f"module.m.{BUCKET}.b"
    placed = {**_change(central, {"bucket": None}), "module_address": "module.m"}
    names = {"references": ["module.m.id", "module.m", "each.key"]}
    document = {
        "format_version": "1.2",
        "terraform_version": "1.14.0",
        "planned_values": {"root_module": {}},
        "resource_changes": [
            *(_change(each, {"bucket": None}) for each in (f"{A}[0]", f"{A}[1]", f'{BLOCK}.s["logs"]')),
            placed,
        ],
        "configuration": {
            "root_module": {
                "resources": [NAMED[0], _setting(names, for_each_expression={"references": [A]})],
                "module_calls": {
                    "m": {"module": {"resources": [NAMED[1]], "outputs": {"id": {"expression": _refs("b")}}}}
                },
            }
        },
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    assert _links(load_plan(path))[central] == [("configures", MARKER, ["bucket"])]


# --- a name known only after the deployment ---------------------------------------------------------


@pytest.mark.parametrize("sensitive", [False, True])
def test_a_shown_name_is_not_read_from_a_bucket_whose_own_name_is_known_later(tmp_path: Path, sensitive: bool) -> None:
    """``bucket = var.name == "" ? aws_s3_bucket.a.id : var.name``, where the plan shows ``var.name``."""
    changes = [_change(A, {"bucket": None}, after_sensitive={"bucket": sensitive})]
    changes.append(_change(f"{BLOCK}.s", {"bucket": "central"}))
    assert _links(_read(tmp_path, changes, NAMED[0], _setting(_refs("a")))) == {}
    links = _links(_read(tmp_path, changes, NAMED[0], _setting(_refs("a"), depends_on=[A])))
    assert links == {A: [("configures", "instance", ["depends_on"])]}


def test_a_shown_name_leaves_the_other_bucket_an_argument_can_name(tmp_path: Path) -> None:
    changes = [_change(A, {"bucket": None}), _change(B, {"bucket": "data"}), _change(f"{BLOCK}.s", {"bucket": "data"})]
    links = _links(_read(tmp_path, changes, *NAMED, _setting(_refs("a", "b"))))
    assert links == {B: [("configures", "instance", ["bucket"])]}


def test_a_removed_setting_stays_linked_to_a_bucket_whose_new_name_is_known_later(tmp_path: Path) -> None:
    changes = [
        _change(A, {"bucket": None}, before={"bucket": "logs"}, action="replace"),
        _change(f"{BLOCK}.s", None, before={"bucket": "logs"}, action="delete"),
    ]
    links = _links(_read(tmp_path, changes, NAMED[0], _setting(_refs("a"))))
    assert links == {A: [("configures", "instance", ["bucket"])]}


def test_a_hidden_name_of_the_setting_shows_nothing_beside_a_name_known_later(tmp_path: Path) -> None:
    changes = [_change(A, {"bucket": None})]
    changes.append(_change(f"{BLOCK}.s", {"bucket": "central"}, after_sensitive={"bucket": True}))
    links = _links(_read(tmp_path, changes, NAMED[0], _setting(_refs("a"))))
    assert links == {A: [("configures", "instance", ["bucket"])]}
