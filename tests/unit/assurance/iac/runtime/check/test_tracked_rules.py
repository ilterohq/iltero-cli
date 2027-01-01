"""The rules of a run the server opened that need no run: the refusals of a reading, and folding the units' results."""

from __future__ import annotations

import pytest
from iltero_schemas.models.providers.aws import AwsAccounts, AwsAccountsRead

from iltero.assurance.iac.runtime.check.refusals import (
    refuse_a_reading_outside_its_time,
    refuse_accounts_not_expected,
)
from iltero.assurance.iac.runtime.check.run_result import (
    NOTHING_WAS_CHECKED,
    RunResult,
    UnitResult,
    fold_unit_results,
)
from iltero.core.exceptions import InvalidInputError
from iltero.core.exit_codes import ExitCode

_ACCOUNT = "1111" + "2222" + "3333"
_TOKEN = "2026-12-04T21:00:00Z"


@pytest.mark.parametrize("read_at", [None, "2026-12-04T15:00:00Z", "2026-12-04T21:00:00Z", "2026-12-04T21:05:00Z"])
def test_a_reading_within_six_hours_before_and_five_minutes_after_the_token_is_accepted(read_at: str | None) -> None:
    refuse_a_reading_outside_its_time(read_at, _TOKEN)


@pytest.mark.parametrize("read_at", ["2026-12-04T14:59:59Z", "2026-12-04T21:05:01Z"])
def test_a_reading_outside_that_time_is_refused(read_at: str) -> None:
    with pytest.raises(InvalidInputError):
        refuse_a_reading_outside_its_time(read_at, _TOKEN)


def test_a_reading_that_names_no_account_is_not_refused_when_none_is_expected() -> None:
    refuse_accounts_not_expected((), ())


def test_an_expected_account_is_accepted() -> None:
    expected = (AwsAccounts(provider="aws", accounts=[_ACCOUNT]),)
    refuse_accounts_not_expected(expected, (AwsAccountsRead(provider="aws", accounts=[_ACCOUNT], regions=[]),))


def _unit(
    name: str,
    code: ExitCode = ExitCode.OK,
    *,
    something: bool = True,
    failed: bool = False,
    applied: bool = True,
) -> UnitResult:
    return UnitResult(name, code, something, failed, applied)


def _fold(*units: UnitResult, empty: bool = False, no_account: bool = False) -> RunResult:
    return fold_unit_results(
        units,
        reading_is_empty=empty,
        reading_names_no_account=no_account,
        applied_documents_only=False,
        unresolved_by_reason={},
        unresolved_failed=0,
    )


def test_units_that_passed_give_0() -> None:
    assert _fold(_unit("a"), _unit("b")).exit_code is ExitCode.OK


def test_a_unit_with_nothing_to_check_beside_a_checked_one_gives_0_and_a_sentence() -> None:
    idle = _unit("b", something=False)
    assert _fold(_unit("a"), idle).exit_code is ExitCode.OK
    assert idle.note == NOTHING_WAS_CHECKED
    assert _unit("a").note is None
    assert _unit("c", ExitCode.COVERAGE_GAP, something=False).note is None


@pytest.mark.parametrize(
    "result",
    [
        _fold(_unit("a", something=False), _unit("b", something=False)),
        _fold(_unit("a"), empty=True),
        _fold(_unit("a"), no_account=True),
        _fold(_unit("a"), _unit("b", applied=False)),
    ],
    ids=["no unit had anything to check", "empty reading", "no account named", "a unit without identities"],
)
def test_what_only_all_units_show_gives_6(result: RunResult) -> None:
    assert result.exit_code is ExitCode.COVERAGE_GAP


def test_the_highest_ranking_code_wins_and_a_failure_is_still_said() -> None:
    failing = _unit("a", ExitCode.ASSERTION_FAILED, failed=True)
    assert _fold(failing, _unit("b")).exit_code is ExitCode.ASSERTION_FAILED
    outranked = _fold(failing, _unit("b", ExitCode.COVERAGE_GAP))
    assert outranked.exit_code is ExitCode.COVERAGE_GAP and outranked.check_failed
    assert not _fold(_unit("b")).check_failed


def test_a_run_of_no_unit_is_refused() -> None:
    with pytest.raises(ValueError, match="at least one unit"):
        _fold()


def test_each_reason_of_an_incomplete_run_is_a_sentence_and_a_complete_run_has_none() -> None:
    assert _fold(_unit("a")).reasons == ()
    incomplete = _fold(_unit("a", something=False, applied=False), empty=True, no_account=True)
    assert len(incomplete.reasons) == 4 and all(reason.endswith(".") for reason in incomplete.reasons)
    assert "1 unit was served no applied identities document." in incomplete.reasons


def test_a_refused_time_is_said_in_hours_and_minutes() -> None:
    with pytest.raises(InvalidInputError, match="more than 6 hours before"):
        refuse_a_reading_outside_its_time("2026-12-04T14:59:59Z", _TOKEN)
    with pytest.raises(InvalidInputError, match="more than 5 minutes after"):
        refuse_a_reading_outside_its_time("2026-12-04T21:05:01Z", _TOKEN)


def test_the_refused_accounts_are_counted_and_never_named() -> None:
    covers = (AwsAccountsRead(provider="aws", accounts=[_ACCOUNT, "4444" + "5555" + "6666"], regions=[]),)
    expected = (AwsAccounts(provider="aws", accounts=["7777" + "8888" + "9999"]),)
    with pytest.raises(InvalidInputError, match="covers 2 cloud accounts that") as refused:
        refuse_accounts_not_expected(expected, covers)
    assert _ACCOUNT not in str(refused.value)


@pytest.mark.parametrize(
    ("unit", "word"),
    [
        (_unit("a"), "checks_met"),
        (_unit("a", something=False), "nothing_to_check"),
        (_unit("a", ExitCode.ASSERTION_FAILED, failed=True), "checks_not_met"),
        (_unit("a", ExitCode.COVERAGE_GAP, failed=True), "checks_not_met"),
        (_unit("a", ExitCode.INDETERMINATE), "undecided"),
        (_unit("a", ExitCode.COVERAGE_GAP), "incomplete"),
        (_unit("a", ExitCode.COVERAGE_GAP, applied=False), "incomplete"),
    ],
)
def test_the_outcome_of_a_unit_is_the_word_its_summary_uses(unit: UnitResult, word: str) -> None:
    assert unit.outcome == word
