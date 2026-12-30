"""Settings paired by index or key are counted in the record, shown to a reader, and counted again by replay."""

from __future__ import annotations

import copy
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.coverage_gaps import SETTINGS_MATCHED_BY_INFERENCE, count_of
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car import verify
from iltero.assurance.car.difference import Difference
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.rederive import Rules
from iltero.assurance.car.scope import _plan_subjects
from iltero.assurance.car.verified import verify_record
from tests.conftest import TERRAFORM_FIXTURES, shipped_file
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.car.conftest import write_kept_files
from tests.unit.conftest import record_plan_stage

RECORDS = Path(str(VECTORS)) / "records" / "iac"
NOT_PUBLIC = "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC.yaml"
MANY, VERSIONS = "aws_s3_bucket.many", "aws_s3_bucket_versioning.many"


@pytest.fixture
def record(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Record:
    """The record of a plan with two buckets and two settings, each paired by ``count.index``."""
    plan = json.loads((TERRAFORM_FIXTURES / "plan-create.json").read_bytes())
    bucket = next(change for change in plan["resource_changes"] if change["address"] == "aws_s3_bucket.logs")
    for address in (MANY, VERSIONS):
        kind, name = address.split(".")
        for index in (0, 1):
            added = copy.deepcopy(bucket)
            added.update({"address": f"{address}[{index}]", "type": kind, "name": name, "index": index})
            added["change"].update({"after": {}, "after_unknown": {"bucket": True}, "after_sensitive": {}})
            plan["resource_changes"].append(added)
    plan["configuration"]["root_module"]["resources"] += [
        {"address": MANY},
        {"address": VERSIONS, "expressions": {"bucket": {"references": [MANY, "count.index"]}}},
    ]
    given = tmp_path / "many.json"
    given.write_text(json.dumps(plan), encoding="utf-8")
    out = record_plan_stage(tmp_path, monkeypatch, [shipped_file(NOT_PUBLIC)], plan=given)
    return load_record(out / "units" / "root")


def test_the_plan_stage_counts_the_settings_it_paired_by_index(record: Record) -> None:
    assert count_of(record.car.stages[Stage.PLAN].coverage.gaps, SETTINGS_MATCHED_BY_INFERENCE) == 2


def _plan_differences(record: Record) -> list[Difference]:
    """What replay finds in the record's scope, from the plan the record keeps. No rule is looked at."""
    found = _plan_subjects(record, Rules({}, {}, {Stage.PLAN: ()}, [], ()), Stage.PLAN, None)
    return [found] if isinstance(found, Difference) else []


def _with_gaps(record: Record, gaps: list[Any]) -> Record:
    plan = record.car.stages[Stage.PLAN]
    changed = plan.model_copy(update={"coverage": plan.coverage.model_copy(update={"gaps": gaps})})
    return replace(record, car=record.car.model_copy(update={"stages": {Stage.PLAN: changed}}))


def test_replay_finds_no_difference_in_the_gaps_of_a_sound_record(record: Record) -> None:
    assert _plan_differences(record) == []


def test_replay_finds_a_record_that_left_out_a_gap_of_its_plan(record: Record) -> None:
    gaps = record.car.stages[Stage.PLAN].coverage.gaps
    (found,) = _plan_differences(_with_gaps(record, [g for g in gaps if g.kind != SETTINGS_MATCHED_BY_INFERENCE]))
    assert found.field == "coverage.gaps"
    assert [gap["kind"] for gap in found.replayed if gap not in found.recorded] == [SETTINGS_MATCHED_BY_INFERENCE]


@pytest.mark.parametrize("name", sorted(path.name for path in RECORDS.glob("*.json") if "packaged" not in path.name))
def test_replay_finds_the_plan_gaps_of_every_sample_record_unchanged(name: str, tmp_path: Path) -> None:
    """The samples hold every kind of plan gap a stage writes, such as a plan that does not say it is whole."""
    document = json.loads((RECORDS / name).read_bytes())
    files = kept_files_of(f"iac/{name}")
    if "plan" not in document["stages"] or not files:
        pytest.skip("the sample has no plan stage, or comes without the files it keeps")
    record = Record(CAR.model_validate(document), document, b"", tmp_path, tmp_path / "car.json", None, None)
    write_kept_files(tmp_path, files)
    assert _plan_differences(record) == []


def test_verification_lists_a_problem_of_an_evaluation_input_once(
    record: Record, monkeypatch: pytest.MonkeyPatch
) -> None:
    def wrong(car: CAR, inputs: object) -> list[tuple[str, str]]:
        return [("events.0", "names the input of another resource")]

    monkeypatch.setattr(verify, "input_problems", wrong)
    source = signing_keys_source()
    verified = verify_record(record, source, None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE)
    assert [problem.where for problem in verified.problems] == ["events.0"]
    assert [problem.where for problem in verify.check_record(record, source).problems] == ["events.0"]
