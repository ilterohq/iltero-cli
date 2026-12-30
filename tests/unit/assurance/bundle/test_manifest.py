from __future__ import annotations

import json

import pytest

from iltero.assurance.bundle.manifest import (
    LOCAL_REVISION,
    MAX_MANIFEST_BYTES,
    MAX_REVISION_CHARS,
    MAX_ROOTS,
    Manifest,
    check_scoped,
    overlapping,
    parse,
    refuse_overlap,
    root_of,
    synthesize,
)
from iltero.core.exceptions import IntegrityError


def test_root_of_places_an_assertion_under_the_assertion_tree() -> None:
    assert root_of("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC") == "iltero/assertions/ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"
    with pytest.raises(ValueError):
        root_of("not an id")


def test_synthesize_gives_one_sorted_root_per_assertion() -> None:
    manifest = synthesize(["ILT.B.X", "ILT.A.X", "ILT.B.X"])
    assert manifest == Manifest(LOCAL_REVISION, ("iltero/assertions/ILT.A.X", "iltero/assertions/ILT.B.X"))
    assert json.loads(manifest.to_bytes()) == {"revision": "local", "roots": list(manifest.roots)}


def test_parse_accepts_a_well_formed_manifest_with_or_without_the_packed_language_version() -> None:
    data = b'{"revision": "r1", "roots": ["iltero/assertions/ILT.A.X"]}'
    assert parse(data) == Manifest("r1", ("iltero/assertions/ILT.A.X",))
    packed = b'{"revision": "r1", "roots": ["iltero/assertions/ILT.A.X"], "rego_version": 1}'
    assert parse(packed) == Manifest("r1", ("iltero/assertions/ILT.A.X",))


@pytest.mark.parametrize(
    "data",
    [
        b"not json",
        b"[]",
        b'{"roots": ["iltero/assertions/ILT.A.X"]}',
        b'{"revision": "", "roots": ["iltero/assertions/ILT.A.X"]}',
        b'{"revision": "r", "roots": []}',
        b'{"revision": "r", "roots": ["iltero/assertions"]}',
        b'{"revision": "r", "roots": ["iltero/assertions/not an id"]}',
        b'{"revision": "r", "roots": ["other/ILT.A.X"]}',
        b'{"revision": "r", "roots": ["iltero/assertions/ILT.A.X/more"]}',
        b'{"revision": "r", "roots": [1]}',
        b'{"revision": "r", "roots": ["iltero/assertions/ILT.A.X"], "extra": 1}',
        b'{"revision": "r", "roots": ["iltero/assertions/ILT.A.X"], "rego_version": 0}',
        b'{"revision": "r", "roots": ["iltero/assertions/ILT.A.X", "iltero/assertions/ILT.A.X"]}',
        b'{"revision": "line\\nbreak", "roots": ["iltero/assertions/ILT.A.X"]}',
        b'{"revision": "' + b"r" * (MAX_REVISION_CHARS + 1) + b'", "roots": ["iltero/assertions/ILT.A.X"]}',
        b"\xff\xfe",
    ],
)
def test_parse_refuses_anything_else(data: bytes) -> None:
    with pytest.raises(IntegrityError):
        parse(data)


def test_parse_bounds_the_number_of_roots() -> None:
    roots = [f"iltero/assertions/ILT.A.X{i}" for i in range(MAX_ROOTS + 1)]
    with pytest.raises(IntegrityError, match="roots must be"):
        parse(json.dumps({"revision": "r", "roots": roots}).encode())


def test_parse_refuses_an_oversized_manifest() -> None:
    with pytest.raises(IntegrityError, match="larger than"):
        parse(b" " * (MAX_MANIFEST_BYTES + 1))


def test_every_module_must_sit_under_a_root() -> None:
    manifest = synthesize(["ILT.A.X"])
    check_scoped(manifest, ["ILT.A.X"])
    with pytest.raises(IntegrityError, match="outside the bundle's roots: ILT.B.X"):
        check_scoped(manifest, ["ILT.A.X", "ILT.B.X"])


def test_overlapping_roots_are_refused() -> None:
    first = synthesize(["ILT.A.X", "ILT.B.X"])
    second = synthesize(["ILT.B.X", "ILT.C.X"])
    assert overlapping(first, second) == ["iltero/assertions/ILT.B.X"]
    with pytest.raises(IntegrityError, match="ILT.B.X"):
        refuse_overlap(first, second)
    refuse_overlap(first, synthesize(["ILT.C.X"]))
