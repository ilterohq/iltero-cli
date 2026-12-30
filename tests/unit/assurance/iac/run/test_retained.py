"""A later stage reads back the plan the record checked, and refuses a file that is no longer it."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from iltero_schemas.canonical import digest_of
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR

from iltero.assurance.artifacts.writer import artifact_name
from iltero.assurance.iac.context.plan import redacted_plan_ref
from iltero.assurance.iac.run.retained import retained_plan
from iltero.assurance.iac.tools import IAC_TOOLS
from iltero.assurance.run.layout import CAR_FILE, OutLayout
from iltero.core.exceptions import IntegrityError, InvalidInputError
from tests.conftest import TERRAFORM


def _car(recorded: Path) -> CAR:
    return CAR.model_validate(json.loads((recorded / "units" / "root" / CAR_FILE).read_bytes()))


def test_the_evaluated_plan_is_read_back_with_the_digests_the_record_names(recorded: Path) -> None:
    car = _car(recorded)
    plan = retained_plan(OutLayout(recorded, "root"), car)
    assert digest_of(plan.tree) == car.change.plan.context_digest
    assert plan.digests()["digest"] == car.change.plan.digest
    assert plan.digests()["artifact_digest_source"] == car.change.plan.artifact_digest_source
    assert plan.resources == plan.tree["resources"]


def test_a_kept_plan_that_changed_is_an_integrity_failure(recorded: Path) -> None:
    car = _car(recorded)
    layout = OutLayout(recorded, "root")
    path = layout.stage_dir(Stage.PLAN) / artifact_name(car.change.plan.context_digest)
    tree = json.loads(path.read_bytes())
    tree["complete"] = not tree["complete"]
    path.write_text(json.dumps(tree), encoding="utf-8")
    with pytest.raises(IntegrityError, match="is not the plan this record checked"):
        retained_plan(layout, car)


def test_a_missing_kept_plan_is_an_integrity_failure(recorded: Path) -> None:
    car = _car(recorded)
    layout = OutLayout(recorded, "root")
    (layout.stage_dir(Stage.PLAN) / artifact_name(car.change.plan.context_digest)).unlink()
    with pytest.raises(IntegrityError, match="The plan this record checked is not here"):
        retained_plan(layout, car)


def test_the_plan_is_read_back_with_the_tool_the_record_names(recorded: Path) -> None:
    assert retained_plan(OutLayout(recorded, "root"), _car(recorded)).iac_tool is TERRAFORM


def test_a_record_that_names_a_tool_this_build_cannot_read_is_refused(
    recorded: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The contract names only tools this build reads, so the registry is emptied to reach the rule."""
    monkeypatch.delitem(IAC_TOOLS, TERRAFORM.name)
    with pytest.raises(
        InvalidInputError, match="names the IaC tool 'terraform', which this version of the CLI cannot read"
    ):
        retained_plan(OutLayout(recorded, "root"), _car(recorded))


def test_a_kept_plan_another_tool_collected_is_an_integrity_failure(recorded: Path) -> None:
    car = _car(recorded)
    refs = [
        ref.model_copy(update={"collector": ref.collector.model_copy(update={"tool": "other_plan"})})
        if ref.collector.tool == TERRAFORM.plan_collector
        else ref
        for ref in car.evidence_refs
    ]
    with pytest.raises(IntegrityError, match="keeps no plan that this tool collected"):
        retained_plan(OutLayout(recorded, "root"), car.model_copy(update={"evidence_refs": refs}))


def test_the_redacted_plan_the_plan_stage_kept_is_read_back_with_the_plan(recorded: Path) -> None:
    car = _car(recorded)
    plan = retained_plan(OutLayout(recorded, "root"), car)
    ref = redacted_plan_ref(car, TERRAFORM.plan_collector)
    assert ref is not None and plan.redacted_plan == json.loads((recorded / ref.path).read_bytes())


@pytest.mark.parametrize("change", ["missing", "edited"])
def test_a_redacted_plan_that_is_missing_or_changed_is_an_integrity_failure(recorded: Path, change: str) -> None:
    car = _car(recorded)
    ref = redacted_plan_ref(car, TERRAFORM.plan_collector)
    assert ref is not None
    path = recorded / ref.path
    if change == "missing":
        path.unlink()
    else:
        path.write_bytes(path.read_bytes().replace(b"{", b"{ ", 1))
    with pytest.raises(IntegrityError, match="kept this redacted plan, but it is not here, or has changed"):
        retained_plan(OutLayout(recorded, "root"), car)


def test_the_redacted_plan_is_the_one_the_scanners_name_else_the_first_plan_the_tool_wrote(recorded: Path) -> None:
    car = _car(recorded)
    first = next(ref for ref in car.evidence_refs if ref.collector.tool == TERRAFORM.plan_collector)
    assert redacted_plan_ref(car, TERRAFORM.plan_collector) == first
    assert redacted_plan_ref(car, "another_tool_plan") is None
    named = car.stages[Stage.PLAN].model_copy(
        update={"scanners": SimpleNamespace(redacted_plan="units/root/artifacts/not-registered")}
    )
    unknown = car.model_copy(update={"stages": {**car.stages, Stage.PLAN: named}})
    assert redacted_plan_ref(unknown, TERRAFORM.plan_collector) is None
