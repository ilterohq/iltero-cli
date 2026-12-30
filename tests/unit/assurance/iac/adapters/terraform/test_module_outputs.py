"""Which instances an index on a module's outputs names, when the outputs hold several resources."""

from __future__ import annotations

from typing import Any

import pytest

from iltero.assurance.iac.adapters.terraform.matches import NOT_SHOWN, ShownText, related_by_position


def _linked(addresses: dict[str, str | None], configuration: dict[str, Any]) -> dict[str, list[tuple[str, int]]]:
    """Per resource that refers to another: each one it is linked to, and how it matched. ``addresses`` gives each
    planned resource its module."""
    resources = [
        {
            "address": address,
            "module": module,
            "deposed": None,
            "type": address.split(".")[-2],
            "mode": "managed",
            "action": "create",
            "before": None,
            "after": {},
        }
        for address, module in addresses.items()
    ]
    links: dict[str, list[tuple[str, int]]] = {}
    for target, sources in enumerate(
        related_by_position(resources, [ShownText({}, {}, frozenset())] * len(resources), configuration)[0]
    ):
        for each in sources:
            links.setdefault(resources[each.source]["address"], []).append(
                (resources[target]["address"], each.certainty)
            )
    return links


def test_an_index_on_a_repeated_module_names_the_module_whatever_its_outputs_hold() -> None:
    """``module.k[each.key].id``, where another output passes on a list of repeated resources from outside.
    The plan does not show which output is read, so it does not show that the bucket is the one named."""
    keys = ("a", "b")
    addresses: dict[str, str | None] = {f'module.k["{key}"].aws_s3_bucket.b': f'module.k["{key}"]' for key in keys}
    addresses |= {f"aws_subnet.s[{number}]": None for number in (0, 1)}
    addresses |= {f'aws_s3_enc.e["{key}"]': None for key in keys}
    outputs = {
        "id": {"expression": {"references": ["aws_s3_bucket.b.id", "aws_s3_bucket.b"]}},
        "subnet_ids": {"expression": {"references": ["var.subnet_ids"]}},
    }
    call = {
        "expressions": {"subnet_ids": {"references": ["aws_subnet.s"]}},
        "module": {"outputs": outputs, "resources": [{"address": "aws_s3_bucket.b"}]},
    }
    setting = {"address": "aws_s3_enc.e", "expressions": {"bucket": {"references": ["module.k", "each.key"]}}}
    root = {"resources": [{"address": "aws_subnet.s"}, setting], "module_calls": {"k": call}}
    links = _linked(addresses, {"root_module": root})
    for key in keys:
        buckets = [link for link in links[f'aws_s3_enc.e["{key}"]'] if "aws_s3_bucket" in link[0]]
        assert buckets == [(f'module.k["{key}"].aws_s3_bucket.b', NOT_SHOWN)]


def test_an_index_on_a_list_that_starts_with_one_more_resource_links_every_instance() -> None:
    """``module.n.ids[1]``, where the output is ``concat([aws_x.main.id], aws_x.more[*].id)``."""
    places = ["module.n.aws_x.main", "module.n.aws_x.more[0]", "module.n.aws_x.more[1]"]
    output = {"expression": {"references": ["aws_x.main.id", "aws_x.main", "aws_x.more"]}}
    inside = {"outputs": {"ids": output}, "resources": [{"address": "aws_x.main"}, {"address": "aws_x.more"}]}
    read = {"references": ["module.n.ids[1]", "module.n.ids", "module.n"]}
    root = {
        "resources": [{"address": "aws_y.r", "expressions": {"x": read}}],
        "module_calls": {"n": {"module": inside}},
    }
    links = _linked({**dict.fromkeys(places, "module.n"), "aws_y.r": None}, {"root_module": root})
    assert [address for address, _match in links["aws_y.r"]] == places


@pytest.mark.parametrize(
    ("references", "linked"),
    [
        (['module.n.all["1"].id', 'module.n.all["1"]', "module.n.all", "module.n"], 3),
        (['module.n.all["a"].id', 'module.n.all["a"]', "module.n.all", "module.n"], 2),
        (["module.n.all", "module.n", "each.key"], 2),
        (["module.n.all", "module.n", "count.index"], 3),
    ],
    ids=["a fixed number", "a fixed name", "the reader's name", "the reader's number"],
)
def test_beside_one_more_resource_a_name_chooses_an_instance_and_a_number_does_not(
    references: list[str], linked: int
) -> None:
    """``module.n.all[…]``, where the output joins ``aws_x.main`` and the repeated ``aws_x.more``."""
    key = "1" if references[-1] == "count.index" or '["1"]' in references[0] else "a"
    output = {"expression": {"references": ["aws_x.more", "aws_x.main"]}}
    inside = {"outputs": {"all": output}, "resources": [{"address": "aws_x.main"}, {"address": "aws_x.more"}]}
    root = {
        "resources": [{"address": "aws_y.r", "expressions": {"x": {"references": references}}}],
        "module_calls": {"n": {"module": inside}},
    }
    places = ["module.n.aws_x.main", f'module.n.aws_x.more["{key}"]', 'module.n.aws_x.more["b"]']
    reader = f'aws_y.r["{key}"]'
    links = _linked({**dict.fromkeys(places, "module.n"), reader: None}, {"root_module": root})
    assert [address for address, _match in links[reader]] == places[:linked]
