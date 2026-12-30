"""How references in a plan's configuration become relations between plan resources."""

from __future__ import annotations

from typing import Any

import pytest
from iltero_schemas.models.common.size_limits import ADDRESS_MAX_LENGTH

from iltero.assurance.iac.adapters.terraform import references as references_module
from iltero.assurance.iac.adapters.terraform.instances import (
    base_address,
    compatible_instances,
    configured_address,
    module_steps,
)
from iltero.assurance.iac.adapters.terraform.matches import INFERRED, NOT_SHOWN, SHOWN, ShownText, related_by_position
from iltero.assurance.iac.adapters.terraform.references import configured_references
from iltero.core.exceptions import InvalidInputError


def _resource(address: str, module: str | None = None, deposed: str | None = None) -> dict[str, Any]:
    kind = address.split(".")[-2]
    named = {"address": address, "module": module, "deposed": deposed}
    return {**named, "type": kind, "mode": "managed", "action": "create", "before": None, "after": {}}


def _related(
    resources: list[dict[str, Any]], configuration: dict[str, Any]
) -> tuple[list[list[tuple[int, int, list[str]]]], list[dict[str, str]]]:
    """Per resource: who refers to it, how certain that is, and where. The plan shows none of the resources' values."""
    related, unresolved = related_by_position(
        resources, [ShownText({}, {}, frozenset())] * len(resources), configuration
    )
    return [[(each.source, each.certainty, list(each.via)) for each in links] for links in related], unresolved


def _config(resources: list[dict[str, Any]], **module_calls: Any) -> dict[str, Any]:
    return {"root_module": {"resources": resources, "module_calls": module_calls}}


def _written_in(configuration: dict[str, Any]) -> dict[str, dict[str, set[str]]]:
    """For each configured resource: the resources it refers to, and where each reference is written."""
    found: dict[str, dict[str, set[str]]] = {}
    for address, places in configured_references(configuration, frozenset()).items():
        found[address] = {}
        for place, reads in places:
            for target, *_ in reads:
                found[address].setdefault(configured_address(target), set()).add(place)
    return found


def _refs(*refs: str) -> dict[str, list[str]]:
    return {"references": list(refs)}


@pytest.mark.parametrize(
    ("address", "base"),
    [
        ("aws_x.a", "aws_x.a"),
        ("aws_x.a[0]", "aws_x.a"),
        ('module.m["k.v"].aws_x.a["b]"]', "module.m.aws_x.a"),
        ('module.m["with \\"quote\\""].aws_x.a', "module.m.aws_x.a"),
    ],
)
def test_base_address_strips_every_index(address: str, base: str) -> None:
    assert base_address(address) == base


@pytest.mark.parametrize(
    ("source", "target", "compatible"),
    [
        (None, None, True),
        (None, 'module.a["x"]', True),
        ('module.a["x"]', None, True),
        ('module.a["x"]', 'module.a["x"]', True),
        ('module.a["x"]', 'module.a["y"]', False),
        ('module.a["x"]', 'module.a["x"].module.b[1]', True),
        ("module.m[1]", "module.m[10]", False),
        ("module.a", "module.ab", True),
        ('module.a["x"]', 'module.b["y"]', True),
        ('module.a["x"].module.c', 'module.a["x"].module.d[0]', True),
    ],
)
def test_only_another_instance_of_the_same_module_is_out_of_reach(source: Any, target: Any, compatible: bool) -> None:
    assert compatible_instances(module_steps(source), module_steps(target)) is compatible


def test_attribute_references_are_named_by_the_attribute_and_constants_are_not_references() -> None:
    configuration = _config(
        [
            {"address": "aws_x.a"},
            {
                "address": "aws_y.b",
                "expressions": {
                    "one": _refs("aws_x.a.id", "aws_x.a"),
                    "nested": [{"inner": _refs("aws_x.a")}],
                    "tags": {"constant_value": {"references": ["aws_x.a"]}},
                },
                "count_expression": _refs("aws_x.a"),
                "depends_on": ["aws_x.a"],
                "provisioners": [{"type": "local-exec", "expressions": {"command": _refs("aws_x.a.id")}}],
            },
        ]
    )
    assert _written_in(configuration)["aws_y.b"] == {"aws_x.a": {"one", "nested", "count", "depends_on", "provisioner"}}


def test_an_argument_named_constant_value_is_a_name_and_its_references_count() -> None:
    configuration = _config(
        [
            {"address": "aws_x.a"},
            {"address": "aws_x.c"},
            {
                "address": "aws_y.b",
                "expressions": {"constant_value": _refs("aws_x.a")},
                "provisioners": [{"type": "local-exec", "expressions": {"constant_value": _refs("aws_x.c")}}],
            },
        ]
    )
    assert _written_in(configuration)["aws_y.b"] == {
        "aws_x.a": {"constant_value"},
        "aws_x.c": {"provisioner"},
    }


def test_a_module_input_is_followed_up_to_the_call_and_an_output_down_to_its_expression() -> None:
    configuration = _config(
        [
            {"address": "aws_s3_bucket.b"},
            {"address": "aws_kms_alias.al", "expressions": {"key": _refs("module.p.key_id")}},
        ],
        m={
            "expressions": {"bucket_id": _refs("aws_s3_bucket.b.id", "aws_s3_bucket.b"), "plain": _refs("var.root")},
            "module": {
                "resources": [
                    {"address": "aws_sns_topic.t", "expressions": {"name": _refs("var.bucket_id", "var.plain")}}
                ]
            },
        },
        p={
            "module": {
                "outputs": {"key_id": {"expression": _refs("aws_kms_key.k.key_id")}},
                "resources": [{"address": "aws_kms_key.k"}],
            }
        },
    )
    references = _written_in(configuration)
    assert references["module.m.aws_sns_topic.t"] == {"aws_s3_bucket.b": {"name"}}
    assert references["aws_kms_alias.al"] == {"module.p.aws_kms_key.k": {"key"}}


def test_what_a_module_call_depends_on_reaches_every_resource_inside_it() -> None:
    configuration = _config(
        [{"address": "aws_x.a"}, {"address": "aws_iam_user.u"}],
        m={
            "depends_on": ["aws_x.a"],
            "for_each_expression": _refs("aws_iam_user.u"),
            "module": {
                "resources": [{"address": "aws_y.inner"}],
                "module_calls": {"n": {"module": {"resources": [{"address": "aws_z.deep"}]}}},
            },
        },
    )
    references = _written_in(configuration)
    assert references["module.m.aws_y.inner"] == {"aws_x.a": {"module"}, "aws_iam_user.u": {"module"}}
    assert references["module.m.module.n.aws_z.deep"] == {"aws_x.a": {"module"}, "aws_iam_user.u": {"module"}}


def test_references_that_are_not_resources_are_dropped_and_missing_resources_are_unresolved() -> None:
    expressions = {
        "x": _refs("local.a", "data.d.x", "each.value", "ephemeral.aws_ssm_parameter.e.value", "aws_gone.g.id")
    }
    resources = [_resource("aws_x.a")]
    related, unresolved = _related(resources, _config([{"address": "aws_x.a", "expressions": expressions}]))
    assert related == [[]]
    assert unresolved == [{"address": "aws_x.a", "reference": "aws_gone.g"}]


def test_for_each_over_a_resource_pairs_instances_by_key_and_falls_back_to_every_instance() -> None:
    resources = [
        _resource('aws_iam_user.u["a"]'),
        _resource('aws_iam_user.u["b"]'),
        _resource('aws_iam_access_key.k["a"]'),
        _resource('aws_iam_access_key.k["b"]'),
        _resource('aws_other.o["z"]'),
    ]
    configuration = _config(
        [
            {"address": "aws_iam_user.u"},
            {"address": "aws_iam_access_key.k", "for_each_expression": _refs("aws_iam_user.u")},
            {"address": "aws_other.o", "for_each_expression": _refs("aws_iam_user.u")},
        ]
    )
    related, _ = _related(resources, configuration)
    assert related[0] == [(2, INFERRED, ["for_each"]), (4, NOT_SHOWN, ["for_each"])]
    assert related[1] == [(3, INFERRED, ["for_each"]), (4, NOT_SHOWN, ["for_each"])]


def test_relations_stay_within_compatible_module_instances_and_skip_deposed_and_self() -> None:
    resources = [
        _resource('module.m["x"].aws_x.a', 'module.m["x"]'),
        _resource('module.m["y"].aws_x.a', 'module.m["y"]'),
        _resource('module.m["x"].aws_x_child.c', 'module.m["x"]'),
        _resource('module.m["y"].aws_x_child.c', 'module.m["y"]'),
        _resource('module.m["y"].aws_x.a', 'module.m["y"]', deposed="old"),
    ]
    configuration = _config(
        [],
        m={
            "module": {
                "resources": [
                    {"address": "aws_x.a", "expressions": {"self_ref": _refs("aws_x.a")}},
                    {"address": "aws_x_child.c", "expressions": {"parent": _refs("aws_x.a.id")}},
                ]
            }
        },
    )
    related, unresolved = _related(resources, configuration)
    assert related[0] == [(2, SHOWN, ["parent"])] and related[1] == [(3, SHOWN, ["parent"])]
    assert related[4] == [] and unresolved == []


# --- the instance an index names -------------------------------------------------------------------
# Each list of references is written as Terraform writes it for the expression beside it.

BUCKETS = [_resource('aws_s3_bucket.b["kms.one"]'), _resource('aws_s3_bucket.b["plain"]')]
OWN = _refs("aws_s3_bucket.b", "each.key")  # aws_s3_bucket.b[each.key].id
FIXED = _refs('aws_s3_bucket.b["plain"].id', 'aws_s3_bucket.b["plain"]', "aws_s3_bucket.b")  # b["plain"].id
ALL = _refs("aws_s3_bucket.b")  # [for bucket in aws_s3_bucket.b : bucket.id]


def _linked(resources: list[dict[str, Any]], configuration: dict[str, Any]) -> dict[str, list[tuple[str, int]]]:
    """Per resource that refers to another: each one it is linked to, and how it matched."""
    related, _ = _related(resources, configuration)
    links: dict[str, list[tuple[str, int]]] = {}
    for target, sources in enumerate(related):
        for source, match, _via in sources:
            links.setdefault(resources[source]["address"], []).append((resources[target]["address"], match))
    return links


def _readers(**configuration: Any) -> dict[str, list[tuple[str, int]]]:
    """The links of an encryption setting made for each of the two buckets."""
    settings = [_resource('aws_s3_enc.e["kms.one"]'), _resource('aws_s3_enc.e["plain"]')]
    written = [{"address": "aws_s3_bucket.b"}, {"address": "aws_s3_enc.e", **configuration}]
    return _linked(BUCKETS + settings, _config(written))


PAIRED = {
    'aws_s3_enc.e["kms.one"]': [('aws_s3_bucket.b["kms.one"]', INFERRED)],
    'aws_s3_enc.e["plain"]': [('aws_s3_bucket.b["plain"]', INFERRED)],
}
EVERY = [('aws_s3_bucket.b["kms.one"]', NOT_SHOWN), ('aws_s3_bucket.b["plain"]', NOT_SHOWN)]


def test_a_reference_through_the_readers_own_key_names_the_instance_with_that_key() -> None:
    assert _readers(expressions={"bucket": _refs("aws_s3_bucket.b", "each.key")}) == PAIRED


def test_an_index_read_from_a_value_of_the_for_each_names_no_instance() -> None:
    """``for_each = { prod = "logs", logs = "archive" }`` gives the instance ``logs`` the key of another bucket."""
    assert _readers(expressions={"bucket": _refs("aws_s3_bucket.b", "each.value")}) == {
        reader: EVERY for reader in PAIRED
    }


def test_a_reference_through_the_readers_own_number_names_the_instance_with_that_number() -> None:
    resources = [_resource(f"{name}[{number}]") for name in ("aws_x.a", "aws_y.b") for number in (0, 1)]
    written = [{"address": "aws_x.a"}, {"address": "aws_y.b", "expressions": {"x": _refs("aws_x.a", "count.index")}}]
    assert _linked(resources, _config(written)) == {
        "aws_y.b[0]": [("aws_x.a[0]", INFERRED)],
        "aws_y.b[1]": [("aws_x.a[1]", INFERRED)],
    }


def test_a_fixed_index_names_one_instance() -> None:
    assert _readers(expressions={"bucket": FIXED}) == {
        reader: [('aws_s3_bucket.b["plain"]', SHOWN)] for reader in PAIRED
    }


@pytest.mark.parametrize(
    "references",
    [ALL, _refs("aws_s3_bucket.b", "each.value.name", "each.value"), _refs("each.key", "aws_s3_bucket.b")],
    ids=["every bucket", "a key taken from a setting", "the key used beside every bucket"],
)
def test_a_reference_that_does_not_show_which_instance_it_names_links_every_one(references: dict[str, Any]) -> None:
    assert _readers(expressions={"bucket": references}) == {reader: EVERY for reader in PAIRED}


def test_a_count_index_after_an_attribute_is_not_an_index_on_the_resource() -> None:
    """``cidrsubnet(aws_vpc.v[0].cidr_block, 8, count.index)`` reads the first network, whatever the number."""
    resources = [_resource("aws_vpc.v[0]"), _resource("aws_vpc.v[1]"), _resource("aws_subnet.s[1]")]
    read = _refs("aws_vpc.v[0].cidr_block", "aws_vpc.v[0]", "aws_vpc.v", "count.index")
    written = [{"address": "aws_vpc.v"}, {"address": "aws_subnet.s", "expressions": {"cidr_block": read}}]
    assert _linked(resources, _config(written)) == {"aws_subnet.s[1]": [("aws_vpc.v[0]", SHOWN)]}


def test_depending_on_every_bucket_does_not_link_a_setting_to_the_others() -> None:
    assert _readers(expressions={"bucket": OWN}, depends_on=["aws_s3_bucket.b"]) == PAIRED
    assert _readers(depends_on=["aws_s3_bucket.b"]) == {reader: EVERY for reader in PAIRED}


def test_one_attribute_that_names_one_bucket_and_another_that_names_all_link_every_one() -> None:
    links = _readers(expressions={"bucket": FIXED, "others": ALL})
    assert links['aws_s3_enc.e["kms.one"]'] == [
        ('aws_s3_bucket.b["kms.one"]', NOT_SHOWN),
        ('aws_s3_bucket.b["plain"]', NOT_SHOWN),
    ]


def test_an_index_on_a_module_names_the_resources_of_that_module_instance() -> None:
    """``module.m[each.key].id`` and ``module.m["plain"].id``, read through the module's output."""
    resources = [
        _resource('module.m["kms.one"].aws_s3_bucket.b', 'module.m["kms.one"]'),
        _resource('module.m["plain"].aws_s3_bucket.b', 'module.m["plain"]'),
        _resource('aws_s3_enc.own["kms.one"]'),
        _resource('aws_s3_enc.own["plain"]'),
        _resource("aws_s3_enc.fixed"),
    ]
    output = {"expression": _refs("aws_s3_bucket.b.id", "aws_s3_bucket.b")}
    configuration = _config(
        [
            {"address": "aws_s3_enc.own", "expressions": {"bucket": _refs("module.m", "each.key")}},
            {
                "address": "aws_s3_enc.fixed",
                "expressions": {"bucket": _refs('module.m["plain"].id', 'module.m["plain"]')},
            },
        ],
        m={"module": {"outputs": {"id": output}, "resources": [{"address": "aws_s3_bucket.b"}]}},
    )
    assert _linked(resources, configuration) == {
        'aws_s3_enc.own["kms.one"]': [('module.m["kms.one"].aws_s3_bucket.b', INFERRED)],
        'aws_s3_enc.own["plain"]': [('module.m["plain"].aws_s3_bucket.b', INFERRED)],
        "aws_s3_enc.fixed": [('module.m["plain"].aws_s3_bucket.b', SHOWN)],
    }


@pytest.mark.parametrize(
    "call",
    [{"expressions": {"id": OWN}}, {"for_each_expression": ALL, "expressions": {"id": _refs("each.value.id")}}],
    ids=["the call names the bucket", "the call repeats over the buckets"],
)
def test_a_setting_inside_a_repeated_module_is_linked_to_the_bucket_of_its_own_instance(call: dict[str, Any]) -> None:
    settings = [_resource(f'module.m["{key}"].aws_s3_enc.e', f'module.m["{key}"]') for key in ("kms.one", "plain")]
    inside = {"resources": [{"address": "aws_s3_enc.e", "expressions": {"bucket": _refs("var.id")}}]}
    configuration = _config([{"address": "aws_s3_bucket.b"}], m={**call, "module": inside})
    assert _linked(BUCKETS + settings, configuration) == {
        'module.m["kms.one"].aws_s3_enc.e': [('aws_s3_bucket.b["kms.one"]', INFERRED)],
        'module.m["plain"].aws_s3_enc.e': [('aws_s3_bucket.b["plain"]', INFERRED)],
    }


def test_every_instance_followed_by_the_key_is_read_as_an_index() -> None:
    """The plan writes ``"${join(",", aws_s3_bucket.b[*].id)} ${each.key}"`` as it writes ``b[each.key]``."""
    assert _readers(expressions={"policy": _refs("aws_s3_bucket.b", "each.key")}) == PAIRED


def test_a_readers_key_that_no_instance_has_links_every_one() -> None:
    resources = [*BUCKETS, _resource('aws_s3_enc.e["other"]')]
    written = [{"address": "aws_s3_bucket.b"}, {"address": "aws_s3_enc.e", "expressions": {"bucket": OWN}}]
    assert _linked(resources, _config(written)) == {'aws_s3_enc.e["other"]': EVERY}


def test_a_fixed_index_the_plan_has_no_instance_for_is_unresolved() -> None:
    read = _refs("aws_x.a[1].id", "aws_x.a[1]", "aws_x.a")
    written = [{"address": "aws_x.a"}, {"address": "aws_y.b", "expressions": {"x": read}}]
    related, unresolved = _related([_resource("aws_x.a[0]"), _resource("aws_y.b")], _config(written))
    assert related == [[], []]
    assert unresolved == [{"address": "aws_y.b", "reference": "aws_x.a"}]


@pytest.mark.parametrize(
    ("instance", "index"),
    [
        ('["0"]', "[0]"),
        ("[0]", '["0"]'),
        ('["a.b"]', '["a.b"]'),
        ('["a]b[c"]', '["a]b[c"]'),
        ('["say \\"x\\"."]', '["say \\"x\\"."]'),
    ],
)
def test_a_fixed_index_matches_the_same_key_however_it_is_written(instance: str, index: str) -> None:
    resources = [_resource(f"aws_x.a{instance}"), _resource('aws_x.a["neighbour"]'), _resource("aws_y.b")]
    read = _refs(f"aws_x.a{index}.id", f"aws_x.a{index}", "aws_x.a")
    written = [{"address": "aws_x.a"}, {"address": "aws_y.b", "expressions": {"x": read}}]
    assert _linked(resources, _config(written)) == {"aws_y.b": [(f"aws_x.a{instance}", SHOWN)]}


def _module(output: dict[str, Any], resource: dict[str, Any], **calls: Any) -> dict[str, Any]:
    return {"module": {"outputs": {"out": {"expression": output}}, "resources": [resource], "module_calls": calls}}


def test_two_instances_of_a_module_named_in_one_output_are_both_linked() -> None:
    """The outer module's output is ``[module.k["a"].out, module.k["b"].out]``."""
    keys = ("a", "b")
    inner = _module(_refs("aws_x.in.id", "aws_x.in"), {"address": "aws_x.in"})
    both = [ref for key in keys for ref in (f'module.k["{key}"].out', f'module.k["{key}"]')]
    outer = _module(_refs(*both), {"address": "aws_z.unused"}, k=inner)
    reader = {"address": "aws_y.r", "expressions": {"ids": _refs("module.outer.out", "module.outer")}}
    resources = [
        _resource(f'module.outer.module.k["{key}"].aws_x.in', f'module.outer.module.k["{key}"]') for key in keys
    ]
    assert _linked([*resources, _resource("aws_y.r")], _config([reader], outer=outer)) == {
        "aws_y.r": [(f'module.outer.module.k["{key}"].aws_x.in', NOT_SHOWN) for key in keys]
    }


def test_a_module_named_by_a_fixed_index_and_then_by_the_readers_key_links_both() -> None:
    """``var.central ? module.k["a"].out : module.k[each.key].out``."""
    keys = ("a", "b")
    read = _refs("var.central", 'module.k["a"].out', 'module.k["a"]', "module.k", "each.key")
    resources = [_resource(f'module.k["{key}"].aws_x.in', f'module.k["{key}"]') for key in keys]
    resources += [_resource(f'aws_y.r["{key}"]') for key in keys]
    inner = _module(_refs("aws_x.in.id", "aws_x.in"), {"address": "aws_x.in"})
    links = _linked(resources, _config([{"address": "aws_y.r", "expressions": {"id": read}}], k=inner))
    first, second = (f'module.k["{key}"].aws_x.in' for key in keys)
    assert links == {
        'aws_y.r["a"]': [(first, INFERRED)],
        'aws_y.r["b"]': [(first, NOT_SHOWN), (second, NOT_SHOWN)],
    }


@pytest.mark.parametrize(
    "written",
    [
        {"for_each_expression": _refs("module.n.out", "module.n")},
        {"expressions": {"bucket": _refs("module.n.out", "module.n", "each.key")}},
    ],
    ids=["repeated over the output", "the output indexed by the key"],
)
def test_the_readers_key_on_a_module_output_names_a_repeated_resource_inside(written: dict[str, Any]) -> None:
    keys = ("kms.one", "plain")
    resources = [_resource(f'module.n.aws_s3_bucket.b["{key}"]', "module.n") for key in keys]
    resources += [_resource(f'aws_s3_enc.e["{key}"]') for key in keys]
    configuration = _config([{"address": "aws_s3_enc.e", **written}], n=_module(ALL, {"address": "aws_s3_bucket.b"}))
    assert _linked(resources, configuration) == {
        f'aws_s3_enc.e["{key}"]': [(f'module.n.aws_s3_bucket.b["{key}"]', INFERRED)] for key in keys
    }


@pytest.mark.parametrize(
    ("read", "expected"),
    [
        (_refs("var.buckets", "each.key"), PAIRED['aws_s3_enc.e["plain"]']),
        (_refs('var.buckets["plain"].id', 'var.buckets["plain"]', "var.buckets"), PAIRED['aws_s3_enc.e["plain"]']),
        (_refs('var.buckets["renamed"]', "var.buckets"), EVERY),
    ],
    ids=["the reader's key", "a fixed key", "a key the caller chose"],
)
def test_an_index_on_a_module_input_names_a_bucket_the_caller_passed(
    read: dict[str, Any], expected: list[tuple[str, int]]
) -> None:
    reader = 'module.m.aws_s3_enc.e["plain"]'
    inside = {"resources": [{"address": "aws_s3_enc.e", "expressions": {"bucket": read}}]}
    configuration = _config([{"address": "aws_s3_bucket.b"}], m={"expressions": {"buckets": ALL}, "module": inside})
    assert _linked([*BUCKETS, _resource(reader, "module.m")], configuration) == {reader: expected}


def test_the_readers_key_never_names_the_module_the_reader_is_in() -> None:
    """Inside ``module.m["x"]``, ``aws_x.a[each.key]`` names an instance of the resource, not of the module."""
    keys = ("a", "x")
    resources = [
        _resource(f'module.m["x"].{name}["{key}"]', 'module.m["x"]') for name in ("aws_x.a", "aws_y.b") for key in keys
    ]
    inside = [
        {"address": "aws_x.a"},
        {"address": "aws_y.b", "expressions": {"x": _refs("aws_x.a", "each.key")}},
    ]
    assert _linked(resources, _config([], m={"module": {"resources": inside}})) == {
        f'module.m["x"].aws_y.b["{key}"]': [(f'module.m["x"].aws_x.a["{key}"]', INFERRED)] for key in keys
    }


def test_too_many_indexed_targets_are_linked_without_their_indexes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Modules nested in modules can name more instances than the CLI keeps apart. No link is lost."""
    monkeypatch.setattr(references_module, "MAX_INDEXED_TARGETS", 1)
    inner = _module(_refs("aws_x.in.id", "aws_x.in"), {"address": "aws_x.in"})
    both = _refs('module.k["a"].out', 'module.k["a"]', 'module.k["b"].out', 'module.k["b"]')
    outer = _module(both, {"address": "aws_z.unused"}, k=inner)
    reader = {"address": "aws_y.r", "expressions": {"ids": _refs("module.outer.out", "module.outer")}}
    places = [f'module.outer.module.k["{key}"]' for key in ("a", "b", "c")]
    resources = [*(_resource(f"{place}.aws_x.in", place) for place in places), _resource("aws_y.r")]
    assert _linked(resources, _config([reader], outer=outer)) == {
        "aws_y.r": [(f"{place}.aws_x.in", NOT_SHOWN) for place in places]
    }


def test_references_that_lead_back_to_themselves_end() -> None:
    loop = {
        "module": {"outputs": {"out": {"expression": _refs("var.in")}}},
        "expressions": {"in": _refs("module.m.out")},
    }
    reader = {"address": "aws_y.r", "expressions": {"x": _refs("module.m.out", "module.m")}}
    assert _linked([_resource("aws_y.r")], _config([reader], m=loop)) == {}


def test_repeating_over_the_output_of_one_module_instance_pairs_by_key() -> None:
    """``for_each = module.k["a"].out``, where the output is every bucket of that module instance."""
    keys = ("kms.one", "plain")
    buckets = [
        _resource(f'module.k["{place}"].aws_s3_bucket.b["{key}"]', f'module.k["{place}"]')
        for place in ("a", "b")
        for key in keys
    ]
    settings = [_resource(f'aws_s3_enc.e["{key}"]') for key in keys]
    written = {"address": "aws_s3_enc.e", "for_each_expression": _refs('module.k["a"].out', 'module.k["a"]')}
    configuration = _config([written], k=_module(ALL, {"address": "aws_s3_bucket.b"}))
    assert _linked(buckets + settings, configuration) == {
        f'aws_s3_enc.e["{key}"]': [(f'module.k["a"].aws_s3_bucket.b["{key}"]', INFERRED)] for key in keys
    }


def test_an_index_on_a_list_of_two_resources_links_every_instance_of_both() -> None:
    """``module.n.out[2]``, where the output joins two repeated resources. Its position is not an instance's number."""
    places = ["aws_x.a[0]", "aws_x.a[1]", "aws_x.b[0]", "aws_x.b[1]", "aws_x.b[2]"]
    resources = [_resource(f"module.n.{place}", "module.n") for place in places]
    joined = _module(_refs("aws_x.a", "aws_x.b"), {"address": "aws_x.a"})
    read = _refs("module.n.out[2]", "module.n.out", "module.n")
    configuration = _config([{"address": "aws_y.r", "expressions": {"x": read}}], n=joined)
    assert _linked([*resources, _resource("aws_y.r")], configuration) == {
        "aws_y.r": [(f"module.n.{place}", NOT_SHOWN) for place in places]
    }


def test_a_reference_too_long_to_be_one_is_refused() -> None:
    with pytest.raises(InvalidInputError, match="a reference longer than"):
        _readers(expressions={"bucket": _refs("aws_s3_bucket.b" + "[" * ADDRESS_MAX_LENGTH)})
