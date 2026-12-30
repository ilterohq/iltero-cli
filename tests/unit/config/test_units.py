"""The project's units file: its rules, the deploy order, and the unit check ``iac check`` makes."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.common.fields import UnitName
from pydantic import TypeAdapter

from iltero.config.load import load
from iltero.config.units import MAX_UNITS, MAX_UNITS_BYTES, Unit, check_unit, project_units
from iltero.core.exceptions import UsageError
from iltero.core.validation import WINDOWS_RESERVED_NAMES
from tests.conftest import PROJECT_CONFIG

# The contract's rule for a name in a units file, as a pattern the test can match against.
UNIT_NAME = re.compile(TypeAdapter(UnitName).json_schema()["pattern"])

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="symlinks")


def _unit(name: str, *depends_on: str, directory: str | None = None) -> dict[str, Any]:
    return {"name": name, "depends_on": list(depends_on), "working_directory": directory or f"units/{name}"}


def _project(root: Path, units: object | None, *, raw: str | None = None, make_dirs: bool = True) -> Path:
    (root / ".iltero").mkdir(parents=True)
    (root / ".iltero" / "config.yml").write_text(PROJECT_CONFIG, encoding="utf-8")
    if raw is not None:
        (root / ".iltero" / "units.json").write_text(raw, encoding="utf-8")
    elif units is not None:
        (root / ".iltero" / "units.json").write_text(json.dumps(units), encoding="utf-8")
        if make_dirs and isinstance(units, dict):
            for entry in units.get("units", []):
                (root / entry["working_directory"]).mkdir(parents=True, exist_ok=True)
    return root


def _units(root: Path) -> tuple[Unit, ...]:
    return project_units(load(root)).units


def _refused(root: Path) -> str:
    with pytest.raises(UsageError) as caught:
        _units(root)
    return caught.value.message


def test_without_a_project_the_one_unit_is_root_at_the_project() -> None:
    assert project_units(None).units == (Unit("root", (), "."),)


def test_without_a_units_file_the_one_unit_is_root_at_the_project(tmp_path: Path) -> None:
    assert _units(_project(tmp_path, None)) == (Unit("root", (), "."),)


def test_units_come_after_their_dependencies_and_ties_go_by_name(tmp_path: Path) -> None:
    units = [_unit("compute", "network", "db"), _unit("network"), _unit("db", "network"), _unit("audit")]
    root = _project(tmp_path, {"version": 1, "units": units})
    assert [u.name for u in _units(root)] == ["audit", "network", "db", "compute"]
    assert _units(root)[-1] == Unit("compute", ("network", "db"), "units/compute")


@pytest.mark.parametrize(
    ("document", "expected"),
    [
        ({"version": 2, "units": [_unit("a")]}, "version"),
        ({"version": 1, "units": []}, "units"),
        ({"version": 1, "units": [_unit("a")], "extra": 1}, "extra"),
        ({"version": 1, "units": [{**_unit("a"), "layer": "x"}]}, "layer"),
        ({"version": 1, "units": [{"name": "a", "depends_on": []}]}, "working_directory"),
        ({"version": 1, "units": [_unit("Network")]}, "must be lowercase"),
        ({"version": 1, "units": [_unit("-a")]}, "units.0.name"),
        ({"version": 1, "units": [_unit("root")]}, "'root' is the unit of a project without units.json"),
        ({"version": 1, "units": [_unit("con")]}, "reserved device name"),
        ({"version": 1, "units": [_unit("a"), _unit("a", directory="units/b")]}, "units appear more than once: a"),
        ({"version": 1, "units": [_unit("a", "b")]}, "depends on units the file does not list: b"),
        ({"version": 1, "units": [_unit("a", "a")]}, "unit a: depends on itself"),
        ({"version": 1, "units": [_unit("a"), _unit("b", "a", "a")]}, "unit b: names a dependency twice"),
        ({"version": 1, "units": [_unit("a", "b"), _unit("b", "a"), _unit("c")]}, "in a cycle: a, b"),
        ({"version": 1, "units": [_unit("a", directory=".")]}, "must name a file or directory"),
        ({"version": 1, "units": [_unit("a", directory="../a")]}, "without '..'"),
        ({"version": 1, "units": [_unit("a", directory="/abs")]}, "relative path"),
        ({"version": 1, "units": [_unit("a", directory="units\\a")]}, "relative path"),
        ({"version": True, "units": [_unit("a")]}, "version"),
        ([_unit("a")], "The top level of the file must be an object"),
    ],
)
def test_a_file_that_breaks_a_rule_is_refused_naming_the_file(tmp_path: Path, document: object, expected: str) -> None:
    message = _refused(_project(tmp_path, document, make_dirs=False))
    assert "units.json" in message and expected in message


def test_a_cycle_names_only_its_members_not_the_units_that_wait_on_it(tmp_path: Path) -> None:
    units = [_unit("a", "b"), _unit("b", "a"), _unit("c", "a")]
    message = _refused(_project(tmp_path, {"version": 1, "units": units}, make_dirs=False))
    assert message.endswith("units depend on each other in a cycle: a, b"), message


@posix_only
def test_a_directory_that_is_a_loop_of_links_is_refused(tmp_path: Path) -> None:
    root = _project(tmp_path, {"version": 1, "units": [_unit("a")]}, make_dirs=False)
    (root / "units").mkdir()
    (root / "units" / "a").symlink_to(root / "units" / "a")
    message = _refused(root)
    assert "The working_directory units/a of unit a" in message, message


def test_a_longer_chain_takes_each_step_in_name_order(tmp_path: Path) -> None:
    units = [_unit("z"), _unit("y", "z"), _unit("b", "z"), _unit("a", "b", "y"), _unit("c")]
    root = _project(tmp_path, {"version": 1, "units": units})
    assert [u.name for u in _units(root)] == ["c", "z", "b", "y", "a"]


def test_too_many_units_are_refused(tmp_path: Path) -> None:
    units = [_unit(f"u{i}") for i in range(MAX_UNITS + 1)]
    assert "units" in _refused(_project(tmp_path, {"version": 1, "units": units}, make_dirs=False))


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ('{"version": 1, "version": 1, "units": []}', "A key appears twice in one object"),
        ('{"version": NaN, "units": []}', "NaN and Infinity are not JSON"),
        ('{\n  "version": 1,\n  oops', "not valid JSON (line 3, column 3)"),
    ],
)
def test_a_file_that_is_not_strict_json_is_refused(tmp_path: Path, raw: str, expected: str) -> None:
    assert expected in _refused(_project(tmp_path, None, raw=raw))


def test_a_file_that_is_not_utf8_is_refused(tmp_path: Path) -> None:
    root = _project(tmp_path, None)
    (root / ".iltero" / "units.json").write_bytes(b"\xff")
    assert "not UTF-8 text" in _refused(root)


def test_a_file_past_its_cap_is_refused(tmp_path: Path) -> None:
    root = _project(tmp_path, None, raw=" " * (MAX_UNITS_BYTES + 1))
    assert f"larger than {MAX_UNITS_BYTES} bytes" in _refused(root)


def test_a_missing_directory_is_refused(tmp_path: Path) -> None:
    root = _project(tmp_path, {"version": 1, "units": [_unit("a")]}, make_dirs=False)
    assert "The working_directory units/a of unit a does not exist" in _refused(root)


def test_a_file_where_a_directory_belongs_is_refused(tmp_path: Path) -> None:
    root = _project(tmp_path, {"version": 1, "units": [_unit("a")]}, make_dirs=False)
    (root / "units").mkdir()
    (root / "units" / "a").write_text("", encoding="utf-8")
    assert "units/a of unit a is not a folder" in _refused(root)


@posix_only
def test_a_directory_that_leads_outside_the_project_through_a_link_is_refused(tmp_path: Path) -> None:
    root = _project(tmp_path / "p", {"version": 1, "units": [_unit("a")]}, make_dirs=False)
    (tmp_path / "elsewhere").mkdir()
    (root / "units").mkdir()
    (root / "units" / "a").symlink_to(tmp_path / "elsewhere")
    assert "leads outside the project through a link" in _refused(root)


def test_two_units_in_one_directory_are_refused(tmp_path: Path) -> None:
    units = [_unit("a", directory="units/x"), _unit("b", directory="units/./x")]
    root = _project(tmp_path, {"version": 1, "units": units})
    assert "The working_directory units/./x of unit b is the same folder as that of unit a" in _refused(root)


@posix_only
def test_a_units_file_that_is_a_link_is_refused(tmp_path: Path) -> None:
    root = _project(tmp_path / "p", None)
    target = tmp_path / "units.json"
    target.write_text(json.dumps({"version": 1, "units": [_unit("a")]}), encoding="utf-8")
    os.symlink(target, root / ".iltero" / "units.json")
    assert "is a link" in _refused(root)


class TestCheckUnit:
    def test_without_a_project_or_a_units_file_any_unit_is_taken(self, tmp_path: Path) -> None:
        check_unit(None, "anything")
        check_unit(load(_project(tmp_path, None)), "anything")

    def test_a_listed_unit_is_taken(self, tmp_path: Path) -> None:
        check_unit(load(_project(tmp_path, {"version": 1, "units": [_unit("a")]})), "a")

    @pytest.mark.parametrize("unit", ["root", "b"])
    def test_an_unlisted_unit_or_the_default_is_refused_naming_the_listed_units(
        self, tmp_path: Path, unit: str
    ) -> None:
        loaded = load(_project(tmp_path, {"version": 1, "units": [_unit("a"), _unit("c")]}))
        with pytest.raises(UsageError, match=f"'{unit}' is not one of them. Pass --unit with one of: a, c"):
            check_unit(loaded, unit)

    def test_an_invalid_units_file_is_refused_even_for_a_listed_name(self, tmp_path: Path) -> None:
        loaded = load(_project(tmp_path, {"version": 1, "units": [_unit("a", "missing")]}))
        with pytest.raises(UsageError, match="does not list: missing"):
            check_unit(loaded, "a")


def test_the_digest_is_of_the_file_s_bytes_and_absent_without_a_file(tmp_path: Path) -> None:
    assert project_units(None).digest is None
    root = _project(tmp_path, {"version": 1, "units": [_unit("b"), _unit("a", "b")]})
    data = (root / ".iltero" / "units.json").read_bytes()
    assert project_units(load(root)).digest == "sha256:" + hashlib.sha256(data).hexdigest()


@pytest.mark.parametrize(
    "name", ["_shared", "a", "a-b_c", "0", "a" * 64, "a" * 65, "-a", "A", "a.b", "a/b", "", "root", "con", "aux"]
)
def test_the_cli_reads_exactly_the_unit_names_the_contract_reads_except_reserved_ones(
    tmp_path: Path, name: str
) -> None:
    """The record repeats the units file's names, so the contract must read every name the CLI accepts.

    The CLI is stricter on purpose: it also refuses ``root`` and the device names Windows reserves.
    """
    contract_accepts = UNIT_NAME.fullmatch(name) is not None
    root = _project(tmp_path, {"version": 1, "units": [_unit(name, directory="units/x")]}, make_dirs=False)
    (root / "units" / "x").mkdir(parents=True)
    try:
        _units(root)
        cli_accepts = True
    except UsageError:
        cli_accepts = False
    reserved = name == "root" or name in WINDOWS_RESERVED_NAMES
    assert cli_accepts == (contract_accepts and not reserved), (name, cli_accepts, contract_accepts)


@pytest.mark.parametrize(
    ("written", "named"), [("units/network", "units/network"), ("./units/network", "units/network")]
)
def test_a_record_names_a_unit_s_directory_without_a_leading_dot_part(written: str, named: str) -> None:
    assert Unit("network", (), written).directory == named


@pytest.mark.parametrize("other", ["units/a", "units"])
def test_a_unit_directory_in_another_project_s_folder_is_refused(tmp_path: Path, other: str) -> None:
    """Each folder's code belongs to one project, so one stack's record never covers another stack's code."""
    root = _project(tmp_path, {"version": 1, "units": [_unit("a")]})
    (root / other / ".iltero").mkdir()
    (root / other / ".iltero" / "config.yml").write_text(PROJECT_CONFIG, encoding="utf-8")
    assert "The working_directory units/a of unit a is in another project's folder" in _refused(root)
