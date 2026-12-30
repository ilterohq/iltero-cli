"""``record verify``'s lines about a deployment, for a record of another activity than an IaC change."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from iltero_schemas.models.common.car import CAR
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.change import not_shown_for
from iltero.assurance.car.completeness import authorization
from iltero.assurance.car.loaded_record import Record
from iltero.assurance.iac.car.binding import binding_problems, deployment_line, plan_binding
from iltero.assurance.iac.car.drift import drift_line
from iltero.assurance.image.build.record_checks import build_line, image_line
from iltero.assurance.run.explain import change_words

# The contract's sample records of an image build and of an image deploy, with the activity each names.
_RECORDS = {"image/local_run_build.json": "image_build", "image/local_run_deploy_rolled_out.json": "image_deploy"}


def _record_of(car: CAR, root: Path = Path("absent")) -> Record:
    """``car`` as a record read from ``root``; with no files there, nothing the record keeps can be read."""
    return Record(car, {}, b"", root, root / "car.json", None, None)


def _car(name: str) -> CAR:
    return CAR.model_validate(json.loads((VECTORS / "records" / name).read_text(encoding="utf-8")))


@pytest.mark.parametrize(("name", "activity"), sorted(_RECORDS.items()))
def test_the_deployment_lines_of_another_activity_s_record_are_not_shown_and_name_it(name: str, activity: str) -> None:
    car = _car(name)
    expected = (
        f"DOES NOT APPLY — this line reads an infrastructure change, and the record is about {change_words(activity)}"
    )
    assert [plan_binding(car), deployment_line(car), drift_line(car)] == [expected] * 3


@pytest.mark.parametrize("name", sorted(_RECORDS))
def test_another_activity_s_record_has_no_plan_binding_problem(name: str) -> None:
    assert binding_problems(_car(name)) == []


def test_an_iac_change_s_record_is_shown() -> None:
    assert not_shown_for(_car("iac/local_run.json")) is None


@pytest.mark.parametrize("name", ["image/local_run_build.json"])
def test_the_authorization_line_of_a_build_says_it_has_no_approval_stage(name: str) -> None:
    assert authorization(_car(name)) == "NOT APPLICABLE — a record about an image build has no approval stage"


def test_the_image_lines_of_a_build_say_what_was_read_and_what_nobody_verified() -> None:
    car = _car("image/local_run_build.json")
    assert "read from the kept index" in image_line(car) and "no registry was consulted" in image_line(car)
    line = build_line(_record_of(car))
    assert "the CLI did not check its signature" in line
    assert "tied to the image by the pipeline only" in line
