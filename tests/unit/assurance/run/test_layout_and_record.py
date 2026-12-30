"""Where a run writes, and what run.json says across units and stages."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes, change_digest, local_run_id
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.checked_content import checked_plan

from iltero.assurance.iac.readings import PlanDigest
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.origin import local_origin
from iltero.assurance.run.record import (
    check_change_open,
    fix_change,
    open_run,
    record_stage,
    write_record,
    write_stage_record,
    write_summary,
    write_unit_record,
)
from iltero.assurance.run.stage_scope import stage_scope_of, tool_opened_scope
from iltero.core.exceptions import IntegrityError, InvalidInputError
from iltero.core.exit_codes import ExitCode

DIGEST = "sha256:" + "a" * 64
# The plan whose digest is DIGEST, as a record names it.
PLAN = PlanDigest(DIGEST, "redacted-1", "terraform")
STARTED = "2026-09-21T12:00:00.000Z"


# What a project that declares no stages expects.
DEFAULT = tool_opened_scope(stage_scope_of(None, "terraform"))


def _record(
    run: dict[str, Any], layout: OutLayout, code: ExitCode, mode: str, content_digest: str = DIGEST
) -> dict[str, Any]:
    return record_stage(run, layout, Stage.PLAN, content_digest=content_digest, exit_code=code, enforcement_mode=mode)


def test_every_path_sits_under_the_unit_and_is_named_relative_to_out(tmp_path: Path) -> None:
    layout = OutLayout(tmp_path / "out", "network")
    unit = tmp_path / "out" / "units" / "network"
    assert layout.run_file == tmp_path / "out" / "run.json"
    assert layout.unit_dir == unit and layout.unit_file == unit / "unit.json"
    assert layout.artifacts_dir == unit / "artifacts"
    assert layout.car_file == unit / "car.json" and layout.summary_file(Stage.PLAN) == unit / "plan" / "summary.json"
    assert layout.stage_dir(Stage.PLAN) == unit / "plan"
    assert layout.contexts_dir(Stage.PLAN) == unit / "plan" / "contexts"
    assert layout.stage_file(Stage.PLAN) == unit / "plan" / "stage.json"
    assert layout.relative(unit / "plan" / "events.json") == "units/network/plan/events.json"


def test_the_run_id_is_derived_from_the_checked_content_s_digest_never_random() -> None:
    assert local_run_id(DIGEST) == local_run_id(DIGEST)
    assert local_run_id(DIGEST) != local_run_id("sha256:" + "b" * 64)


def test_a_new_run_record_names_the_run_and_a_second_unit_extends_it(tmp_path: Path) -> None:
    first = OutLayout(tmp_path / "out", "root")
    run = open_run(
        first,
        run_identity=local_origin(advisory=False).terms.run_identity(local_run_id(DIGEST)),
        content_digest=DIGEST,
        environment="production",
        started_at=STARTED,
        stages=DEFAULT,
        units_file=None,
    )
    assert run["run"] == {"id": local_run_id(DIGEST), "opened_by": "local"}
    assert run["units"] == {} and run["exit_codes"] == {} and run["units_file"] is None
    run = _record(run, first, ExitCode.ASSERTION_FAILED, "enforcing", DIGEST)
    second = OutLayout(tmp_path / "out", "network")
    other = "sha256:" + "c" * 64
    reread = open_run(
        second,
        run_identity=local_origin(advisory=False).terms.run_identity(local_run_id(other)),
        content_digest=other,
        environment="production",
        started_at="later",
        stages=DEFAULT,
        units_file=None,
    )
    assert reread["run"] == run["run"] and reread["started_at"] == "2026-09-21T12:00:00.000Z"
    reread = _record(reread, second, ExitCode.INDETERMINATE, "advisory", other)
    assert reread["units"] == {
        "root": {
            "content_digest": DIGEST,
            "change_digest": None,
            "stages": {"plan": {"exit_code": 1, "enforcement_mode": "enforcing"}},
        },
        "network": {
            "content_digest": other,
            "change_digest": None,
            "stages": {"plan": {"exit_code": 3, "enforcement_mode": "advisory"}},
        },
    }
    assert reread["exit_codes"] == {"plan": 3}
    assert json.loads(first.run_file.read_bytes()) == reread


def test_a_stage_code_never_goes_down_when_a_later_unit_does_better(tmp_path: Path) -> None:
    layout = OutLayout(tmp_path / "out", "root")
    run = open_run(
        layout,
        run_identity=local_origin(advisory=False).terms.run_identity(local_run_id(DIGEST)),
        content_digest=DIGEST,
        environment=None,
        started_at=STARTED,
        stages=DEFAULT,
        units_file=None,
    )
    run = _record(run, layout, ExitCode.COVERAGE_GAP, "enforcing", DIGEST)
    other = OutLayout(tmp_path / "out", "network")
    run = _record(run, other, ExitCode.OK, "enforcing", "sha256:" + "d" * 64)
    assert run["exit_codes"] == {"plan": 6}
    # The same unit again, over the same plan, may only raise its own code.
    run = _record(run, layout, ExitCode.OK, "enforcing", DIGEST)
    assert run["units"]["root"]["stages"]["plan"]["exit_code"] == 6


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ({"apiVersion": "something/else"}, "not a run record"),
        ({"apiVersion": "iltero.com/v1", "kind": "RunRecord"}, "run: Field required"),
        ({"apiVersion": "iltero.com/v1", "kind": "RunRecord", "run": {"id": "x", "opened_by": "local"}}, "run.id"),
        ({"apiVersion": "iltero.com/v1", "kind": "RunRecord", "extra": 1}, "input: Extra inputs are not permitted"),
    ],
    ids=["wrong version", "incomplete", "malformed id", "unknown key"],
)
def test_a_file_that_is_not_a_run_record_of_this_version_is_refused(
    tmp_path: Path, document: dict[str, Any], message: str
) -> None:
    layout = OutLayout(tmp_path / "out", "root")
    layout.run_file.parent.mkdir(parents=True)
    layout.run_file.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(InvalidInputError, match=re.escape(message)):
        open_run(
            layout,
            run_identity=local_origin(advisory=False).terms.run_identity(local_run_id(DIGEST)),
            content_digest=DIGEST,
            environment=None,
            started_at=STARTED,
            stages=DEFAULT,
            units_file=None,
        )


def test_a_forged_run_id_or_basis_is_refused(tmp_path: Path) -> None:
    layout = OutLayout(tmp_path / "out", "root")
    run = open_run(
        layout,
        run_identity=local_origin(advisory=False).terms.run_identity(local_run_id(DIGEST)),
        content_digest=DIGEST,
        environment=None,
        started_at=STARTED,
        stages=DEFAULT,
        units_file=None,
    )
    forged = {**run, "run": {"id": run["run"]["id"], "opened_by": "server"}}
    layout.run_file.parent.mkdir(parents=True, exist_ok=True)
    layout.run_file.write_text(json.dumps(forged), encoding="utf-8")
    with pytest.raises(IntegrityError, match="names a different run"):
        open_run(
            layout,
            run_identity=local_origin(advisory=False).terms.run_identity(local_run_id(DIGEST)),
            content_digest=DIGEST,
            environment=None,
            started_at=STARTED,
            stages=DEFAULT,
            units_file=None,
        )


def test_a_unit_recorded_over_another_plan_or_environment_is_refused(tmp_path: Path) -> None:
    layout = OutLayout(tmp_path / "out", "root")
    run = open_run(
        layout,
        run_identity=local_origin(advisory=False).terms.run_identity(local_run_id(DIGEST)),
        content_digest=DIGEST,
        environment="production",
        started_at=STARTED,
        stages=DEFAULT,
        units_file=None,
    )
    _record(run, layout, ExitCode.OK, "enforcing", DIGEST)
    with pytest.raises(InvalidInputError, match="recorded with a different plan"):
        open_run(
            layout,
            run_identity=local_origin(advisory=False).terms.run_identity(local_run_id(DIGEST)),
            content_digest="sha256:" + "e" * 64,
            environment="production",
            started_at=STARTED,
            stages=DEFAULT,
            units_file=None,
        )
    with pytest.raises(InvalidInputError, match="recorded for environment"):
        open_run(
            layout,
            run_identity=local_origin(advisory=False).terms.run_identity(local_run_id(DIGEST)),
            content_digest=DIGEST,
            environment="staging",
            started_at=STARTED,
            stages=DEFAULT,
            units_file=None,
        )


def _run_of(units: dict[str, str], fixed: dict[str, str] | None = None) -> dict[str, Any]:
    stages = {"plan": {"exit_code": 0, "enforcement_mode": "enforcing"}}
    fixed = fixed or {}
    return {
        "environment": "staging",
        "units": {
            name: {"content_digest": plan, "change_digest": fixed.get(name), "stages": stages}
            for name, plan in units.items()
        },
    }


def _change(unit: str, environment: str | None = "staging") -> str:
    return change_digest("iac_change", unit, environment, _checked(DIGEST))


def test_a_unit_s_change_is_its_plan_in_the_run_s_environment(tmp_path: Path) -> None:
    """The same plan in another environment is another change, so an approval for one never covers the other."""
    run = fix_change(_run_of({"root": DIGEST}), OutLayout(tmp_path, "root"), PLAN)
    assert run["units"]["root"]["change_digest"] == _change("root")
    assert _change("root") != _change("root", "production")
    unscoped = fix_change({**_run_of({"root": DIGEST}), "environment": None}, OutLayout(tmp_path, "root"), PLAN)
    assert unscoped["units"]["root"]["change_digest"] == _change("root", None)


def test_each_unit_s_change_covers_its_own_plan_and_leaves_the_others_open(tmp_path: Path) -> None:
    plans = {"network": DIGEST, "database": "sha256:" + "b" * 64}
    run = fix_change(_run_of(plans), OutLayout(tmp_path, "network"), PLAN)
    assert run["units"]["network"]["change_digest"] == _change("network")
    assert run["units"]["database"]["change_digest"] is None


def test_a_unit_planned_after_another_unit_s_change_was_fixed_is_taken(tmp_path: Path) -> None:
    """Units are planned, approved and applied one after another in one run."""
    fixed = {"network": _change("network")}
    check_change_open(_run_of({"network": DIGEST}, fixed), OutLayout(tmp_path, "compute"))


def test_a_later_pre_deploy_of_the_same_unit_fixes_the_same_change(tmp_path: Path) -> None:
    fixed = {"root": _change("root")}
    run = fix_change(_run_of({"root": DIGEST}, fixed), OutLayout(tmp_path, "root"), PLAN)
    assert run["units"]["root"]["change_digest"] == fixed["root"]


@pytest.mark.parametrize(
    "units", [{}, {"other": DIGEST}, {"root": "sha256:" + "c" * 64}], ids=["no unit", "another unit", "another plan"]
)
def test_a_run_that_does_not_list_the_unit_s_own_plan_is_refused(tmp_path: Path, units: dict[str, str]) -> None:
    """The change must cover the plan being approved, whatever the run file says."""
    with pytest.raises(InvalidInputError, match="does not list unit 'root' with the plan that its record checked"):
        fix_change(_run_of(units), OutLayout(tmp_path, "root"), PLAN)


def test_a_new_plan_for_a_unit_is_refused_once_its_change_is_fixed(tmp_path: Path) -> None:
    check_change_open(_run_of({"root": DIGEST}), OutLayout(tmp_path, "root"))
    fixed = {"root": _change("root")}
    with pytest.raises(InvalidInputError, match="already holds a change for unit 'root', but its record is missing"):
        check_change_open(_run_of({"root": DIGEST}, fixed), OutLayout(tmp_path, "root"))


UNITS_FILE = {
    "path": ".iltero/units.json",
    "digest": DIGEST,
    "units": [
        {"name": "network", "directory": "network", "depends_on": []},
        {"name": "compute", "directory": "compute", "depends_on": ["network"]},
    ],
}


def test_the_run_records_the_units_file_and_refuses_another_one_later(tmp_path: Path) -> None:
    layout = OutLayout(tmp_path / "out", "network")
    run = open_run(
        layout,
        run_identity=local_origin(advisory=False).terms.run_identity(local_run_id(DIGEST)),
        content_digest=DIGEST,
        environment="production",
        started_at=STARTED,
        stages=DEFAULT,
        units_file=UNITS_FILE,
    )
    assert run["units_file"] == UNITS_FILE
    _record(run, layout, ExitCode.OK, "enforcing", DIGEST)
    for other in (None, {**UNITS_FILE, "digest": "sha256:" + "d" * 64}):
        with pytest.raises(InvalidInputError, match="units file differs from the one this run started with"):
            open_run(
                layout,
                run_identity=local_origin(advisory=False).terms.run_identity(local_run_id(DIGEST)),
                content_digest=DIGEST,
                environment="production",
                started_at=STARTED,
                stages=DEFAULT,
                units_file=other,
            )


def _checked(plan_digest: str) -> dict[str, str]:
    """The checked content a Terraform plan with ``plan_digest`` names, as the change digest takes it."""
    content: dict[str, str] = checked_plan(plan_digest, "redacted-1", "terraform").model_dump(mode="json")
    return content


def _indented(path: Path) -> bool:
    """Whether the file is indented JSON with its keys sorted and a final newline."""
    text = path.read_text(encoding="utf-8")
    return text == json.dumps(json.loads(text), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def test_the_files_no_digest_covers_are_indented_for_a_person_to_read(tmp_path: Path) -> None:
    layout = OutLayout(tmp_path / "out", "root")
    run = open_run(
        layout,
        run_identity=local_origin(advisory=False).terms.run_identity(local_run_id(DIGEST)),
        content_digest=DIGEST,
        environment="production",
        started_at=STARTED,
        stages=DEFAULT,
        units_file=None,
    )
    _record(run, layout, ExitCode.OK, "enforcing")
    document = {"apiVersion": "iltero.com/v1", "title": "Ünïcode stays as written"}
    write_unit_record(layout, {"unit": "root"})
    write_stage_record(layout, Stage.PLAN, document)
    write_summary(layout, Stage.PLAN, document)
    for path in (layout.run_file, layout.unit_file, layout.stage_file(Stage.PLAN), layout.summary_file(Stage.PLAN)):
        assert _indented(path), path
    assert "Ünïcode" in layout.summary_file(Stage.PLAN).read_text(encoding="utf-8")


def test_the_record_is_written_in_canonical_json_because_its_integrity_covers_that_form(tmp_path: Path) -> None:
    layout = OutLayout(tmp_path / "out", "root")
    document = {"apiVersion": "iltero.com/v1", "kind": "ChangeAssuranceRecord", "b": [1, 2], "a": "x"}
    write_record(layout, document)
    assert layout.car_file.read_bytes() == canonical_bytes(document)
