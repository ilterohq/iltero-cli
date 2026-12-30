"""What `record report` says about a deployment whose state after the apply was not read.

It reads the contract's own sample record of such a deployment, written by hand from an apply log with a damaged line.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.coverage_gaps import StateNotReadGap
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.record_package import read_record
from iltero.assurance.car.report.model import Paragraph
from iltero.assurance.car.report.rechecked import (
    COVERAGE_GAP,
    COVERAGE_GAPS_NAMED,
    not_rechecked,
)
from iltero.assurance.car.report.words import DEPLOYMENT_GAPS, gap_sentence
from iltero.assurance.iac.car import report as iac_report
from iltero.assurance.iac.car.binding import STATE_NOT_READ_LINE, deployment_line
from iltero.assurance.iac.car.report import NO_IDENTITIES_WITHOUT_STATE, STATE_NOT_READ_PARAGRAPH, IacReport

SAMPLE = Path(str(VECTORS)) / "records" / "iac" / "local_run_state_not_read_from_a_damaged_apply_log.json"


@pytest.fixture
def car() -> CAR:
    return read_record(SAMPLE)[0]


def test_the_deployment_section_says_the_state_was_not_read(car: CAR) -> None:
    blocks = IacReport().deployment_blocks(car)
    assert Paragraph(STATE_NOT_READ_PARAGRAPH) in blocks


def test_the_cloud_identities_row_says_why_none_are_recorded(car: CAR) -> None:
    assert iac_report._identities(car) == NO_IDENTITIES_WITHOUT_STATE


def test_a_change_only_the_state_would_have_settled_is_said_to_be_unknown_for_that_reason(car: CAR) -> None:
    line = deployment_line(car)
    assert "2 unknown (the state after the apply was not read)" in line
    assert line.endswith(STATE_NOT_READ_LINE)


def test_the_gap_has_its_own_sentence(car: CAR) -> None:
    (gap,) = [gap for gap in car.stages[Stage.POST_DEPLOY].coverage.gaps if isinstance(gap, StateNotReadGap)]
    assert gap_sentence(gap) == DEPLOYMENT_GAPS["state_not_read"]


def test_the_report_lists_the_state_not_read_among_what_the_record_did_not_recheck(car: CAR) -> None:
    """The state not read is the stage's one gap reason. The coverage-gap alert names it, so no second alert repeats
    it."""
    found = {reason.rule_id: reason.message for reason in not_rechecked(car) if reason.stage is Stage.POST_DEPLOY}
    assert set(found) == {COVERAGE_GAP, COVERAGE_GAPS_NAMED}
    assert "The state after the apply was not read, so no outcome of the apply was held to it." in found[COVERAGE_GAP]
