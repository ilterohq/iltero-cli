"""Tests for the exit-code table: precedence, closed set, downgrade rules."""

from __future__ import annotations

import pytest

from iltero.core.exit_codes import DOWNGRADEABLE, PRECEDENCE, ExitCode, downgrade, highest


class TestTable:
    def test_values_are_the_contract(self) -> None:
        assert {c.name: c.value for c in ExitCode} == {
            "OK": 0,
            "ASSERTION_FAILED": 1,
            "USAGE_ERROR": 2,
            "INDETERMINATE": 3,
            "EVALUATOR_ERROR": 4,
            "INVALID_INPUT": 5,
            "COVERAGE_GAP": 6,
            "RECORD_NOT_SAVED": 7,
            "SOURCE_NOT_IDENTIFIED": 8,
            "INTEGRITY_FAILED": 9,
            "REPLAY_MISMATCH": 10,
        }

    def test_no_match_is_the_environment_detect_alias_for_three(self) -> None:
        assert ExitCode.NO_MATCH is ExitCode.INDETERMINATE
        assert ExitCode.NO_MATCH == 3

    def test_precedence_covers_every_code_exactly_once(self) -> None:
        assert sorted(PRECEDENCE) == sorted(ExitCode)
        assert len(PRECEDENCE) == len(set(PRECEDENCE))

    def test_precedence_order(self) -> None:
        assert [c.value for c in PRECEDENCE] == [2, 5, 9, 10, 7, 8, 6, 4, 3, 1, 0]


class TestHighest:
    def test_empty_is_refused(self) -> None:
        """No codes means no verdict; it must never aggregate to OK."""
        with pytest.raises(ValueError):
            highest([])

    def test_foreign_integers_are_refused(self) -> None:
        """An integer outside the table is never silently dropped or passed through."""
        with pytest.raises(ValueError):
            highest([11])  # type: ignore[list-item]
        with pytest.raises(ValueError):
            downgrade(11, frozenset())  # type: ignore[arg-type]

    def test_usage_beats_everything(self) -> None:
        assert highest([ExitCode.REPLAY_MISMATCH, ExitCode.USAGE_ERROR, ExitCode.OK]) is ExitCode.USAGE_ERROR

    def test_integrity_beats_evaluation_outcomes(self) -> None:
        assert highest([ExitCode.ASSERTION_FAILED, ExitCode.INTEGRITY_FAILED]) is ExitCode.INTEGRITY_FAILED

    def test_coverage_gap_beats_assertion_failed(self) -> None:
        """A required assertion that was never evaluated has produced nothing
        to waive, so it must not be reported under the waivable code."""
        assert highest([ExitCode.ASSERTION_FAILED, ExitCode.COVERAGE_GAP]) is ExitCode.COVERAGE_GAP

    def test_multi_unit_folds_by_precedence_not_numeric_maximum(self) -> None:
        assert highest([ExitCode.OK, ExitCode.INDETERMINATE, ExitCode.ASSERTION_FAILED]) is ExitCode.INDETERMINATE
        assert highest([ExitCode.USAGE_ERROR, ExitCode.REPLAY_MISMATCH]) is ExitCode.USAGE_ERROR
        assert highest([ExitCode.INTEGRITY_FAILED, ExitCode.REPLAY_MISMATCH]) is ExitCode.INTEGRITY_FAILED


class TestDowngrade:
    def test_only_one_and_three_are_downgradeable(self) -> None:
        assert DOWNGRADEABLE == {ExitCode.ASSERTION_FAILED, ExitCode.INDETERMINATE}

    def test_assertion_failed_waived(self) -> None:
        assert downgrade(ExitCode.ASSERTION_FAILED, frozenset({ExitCode.ASSERTION_FAILED})) is ExitCode.OK

    def test_indeterminate_survives_when_only_failed_is_waived(self) -> None:
        """At post-verify ``--advisory`` waives 1 but not 3."""
        assert downgrade(ExitCode.INDETERMINATE, frozenset({ExitCode.ASSERTION_FAILED})) is ExitCode.INDETERMINATE

    @pytest.mark.parametrize("code", [c for c in ExitCode if c >= 4])
    def test_four_to_ten_cannot_be_waived(self, code: ExitCode) -> None:
        with pytest.raises(ValueError):
            downgrade(code, frozenset({code}))
        assert downgrade(code, DOWNGRADEABLE) is code

    def test_indeterminate_waived_at_plan_stage(self) -> None:
        assert downgrade(ExitCode.INDETERMINATE, DOWNGRADEABLE) is ExitCode.OK

    @pytest.mark.parametrize("code", list(ExitCode))
    def test_nothing_waived_is_identity(self, code: ExitCode) -> None:
        assert downgrade(code, frozenset()) is code

    def test_ok_stays_ok(self) -> None:
        assert downgrade(ExitCode.OK, DOWNGRADEABLE) is ExitCode.OK
