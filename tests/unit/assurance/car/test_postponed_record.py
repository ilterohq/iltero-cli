"""A record whose plan stage postponed a check: its status while the check is open, and the reader's check of it.

The record is the contract's vector of a plan stage that postponed one check and a run that stopped before
post-verify.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.evidence_status import EVALUATOR_ERROR_REASON, OPEN_CHECKS_REASON, PLAN_REASON
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.build import _with_top_level
from iltero.assurance.car.kept_files import kept_problems, record_kept_files
from iltero.assurance.car.loaded_record import Record

DOCUMENT: dict[str, Any] = json.loads((VECTORS / "records" / "iac" / "local_run_postponed.json").read_bytes())
WITHOUT: dict[str, Any] = json.loads((VECTORS / "records" / "iac" / "local_run.json").read_bytes())


def test_a_record_with_a_check_still_open_has_gaps_for_that_reason() -> None:
    document = copy.deepcopy(DOCUMENT)
    document["evidence_status"] = {"value": "whole", "reasons": []}
    assert _with_top_level(document)["evidence_status"] == DOCUMENT["evidence_status"]


def _reasons(stage_reasons: list[dict[str, Any]]) -> list[tuple[str, str | None]]:
    """The record's gap reasons, with the plan stage's evidence given ``stage_reasons``."""
    document = copy.deepcopy(DOCUMENT)
    document["stages"]["plan"]["evidence_status"] = {"value": "has_gaps", "reasons": stage_reasons}
    status = _with_top_level(document)["evidence_status"]
    return [(gap["reason"], gap["stage"]) for gap in status["reasons"]]


def test_a_stage_reason_the_contract_ranks_first_is_listed_before_the_open_checks() -> None:
    """An evaluation that failed explains more than an open check, so it leads. The open checks stay listed."""
    failed = [{"reason": EVALUATOR_ERROR_REASON, "stage": None, "detail": "an evaluation failed"}]
    assert _reasons(failed) == [(EVALUATOR_ERROR_REASON, "plan"), (OPEN_CHECKS_REASON, None)]


def test_open_checks_are_listed_before_a_stage_reason_the_contract_ranks_after_them() -> None:
    plan = [{"reason": PLAN_REASON, "stage": None, "detail": "x"}]
    assert _reasons(plan) == [(OPEN_CHECKS_REASON, None), (PLAN_REASON, "plan")]


def test_a_record_whose_plan_stage_postponed_nothing_keeps_its_stages_status() -> None:
    assert _with_top_level(copy.deepcopy(WITHOUT))["evidence_status"] == WITHOUT["evidence_status"]


def test_a_record_that_postponed_nothing_has_no_problem_about_it(tmp_path: Path) -> None:
    record = Record(CAR.model_validate(WITHOUT), WITHOUT, b"", tmp_path, tmp_path / "car.json", None, None)
    # The record's kept files are not given here, so only the problems about postponed checks are looked at.
    assert _postponed_problems(record) == []


def test_a_postponed_check_whose_plan_the_record_does_not_keep_is_a_problem(tmp_path: Path) -> None:
    record = Record(CAR.model_validate(DOCUMENT), DOCUMENT, b"", tmp_path, tmp_path / "car.json", None, None)
    problems = _postponed_problems(record)
    assert problems == [("stages.plan.postponed_checks", "names checks of a plan the record does not keep")]


def _postponed_problems(record: Record) -> list[tuple[str, str]]:
    """The problems the contract finds with the checks a stage postponed."""
    files = record_kept_files(record)
    return [
        (problem.where, problem.message) for problem in kept_problems(record, files, {}) if "postponed" in problem.where
    ]
