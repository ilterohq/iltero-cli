"""How the runtime check of a run the server opened writes each unit's record with the unit's own terms, and what the
run's file and each unit's summary say."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest

from iltero.assurance.car import written_record_check as written_check
from iltero.assurance.iac.runtime.check import record as record_module
from iltero.assurance.iac.runtime.check import tracked as tracked_module
from iltero.assurance.iac.runtime.check.run_result import (
    ANOTHER_UNIT_REASON,
    UnitResult,
    fold_unit_results,
    reasons_of,
)
from iltero.assurance.iac.runtime.check.tracked import UnitTerms, prepared_runtime_check
from iltero.assurance.run import stage as stage_module
from iltero.assurance.run.origin import RunTerms
from iltero.assurance.run.result import CHECKS_MET
from iltero.core.exceptions import EvaluatorError, IntegrityError, InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.iac.runtime.check.tracked_samples import (
    FAILS_ARN,
    LEFT_OUT_ARN,
    MAIN,
    OUTSIDE_THE_TIME,
    TOKEN_TIME,
    inputs_of,
    inputs_with_report,
    lines_said,
    main_terms,
    record_of,
    run_check,
    run_file_of,
    sample,
    sample_findings,
    served_run,
    terms_of,
    unit_terms,
    written_records,
)

pytestmark = pytest.mark.usefixtures("as_the_tracked_samples")


def test_an_incomplete_run_is_said_in_each_units_summary(tmp_path: Path) -> None:
    checked = run_check(inputs_of(sample(f"{MAIN}_empty_reading"), tmp_path))
    for outcome in checked.written.values():
        summary = json.loads(outcome.summary_file.read_bytes())
        assert summary["run_exit_code"] == int(ExitCode.COVERAGE_GAP)
        assert summary["run_reasons"] == list(checked.result.reasons) != []


def test_a_unit_with_nothing_to_check_is_never_written_as_checks_met(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    written: list[str] = []
    write = stage_module.write_summary

    def watch(layout: Any, stage: Any, document: dict[str, Any]) -> None:
        written.append(document["outcome"])
        write(layout, stage, document)

    monkeypatch.setattr(stage_module, "write_summary", watch)
    run_check(inputs_of(sample(f"{MAIN}_empty_reading_no_selected_type"), tmp_path))
    assert written and CHECKS_MET not in written


@pytest.mark.parametrize(("token_time", "said"), OUTSIDE_THE_TIME)
def test_a_reading_outside_the_first_tokens_time_is_refused_before_any_record(
    tmp_path: Path, token_time: str, said: str
) -> None:
    inputs = inputs_of(sample(MAIN), tmp_path)
    with pytest.raises(InvalidInputError, match=said):
        run_check(dataclasses.replace(inputs, terms=terms_of(sample(MAIN), server_time=token_time)))
    assert written_records(tmp_path) == [] and not (tmp_path / "out" / "run.json").exists()


@pytest.mark.parametrize(("token_time", "said"), OUTSIDE_THE_TIME)
def test_a_units_own_token_outside_the_time_leaves_earlier_records_complete(
    tmp_path: Path, token_time: str, said: str
) -> None:
    inputs = inputs_of(sample(MAIN), tmp_path)
    with pytest.raises(InvalidInputError, match=said), prepared_runtime_check(inputs) as check:
        check.write(unit_terms(inputs, "database"))
        check.write(main_terms("left-out", server_time=token_time))
    assert check.units == ("left-out",)
    assert written_records(tmp_path) == [tmp_path / "out" / "units" / "database" / "car.json"]
    run = run_file_of(tmp_path)
    assert list(run["units"]) == ["database"]
    assert run["units_due"] == ["database", "left-out"]
    assert run["exit_codes"] == {"runtime": int(check.result.exit_code)}


def test_the_run_file_gives_the_runs_code_from_the_first_write_and_each_unit_its_own(tmp_path: Path) -> None:
    inputs = inputs_of(sample(MAIN), tmp_path)
    with prepared_runtime_check(inputs) as check:
        check.write(unit_terms(inputs, "database"))
        assert run_file_of(tmp_path)["exit_codes"] == {"runtime": int(ExitCode.COVERAGE_GAP)}
        check.write(unit_terms(inputs, "left-out"))
    run = run_file_of(tmp_path)
    own = {name: unit["stages"]["runtime"]["exit_code"] for name, unit in run["units"].items()}
    assert own == {unit.unit: int(unit.exit_code) for unit in check.result.units}
    assert own["database"] == int(ExitCode.ASSERTION_FAILED)
    assert run["exit_codes"] == {"runtime": int(ExitCode.COVERAGE_GAP)}


def test_each_record_holds_the_time_of_its_own_units_token_and_never_the_provisional_one(tmp_path: Path) -> None:
    inputs = inputs_of(sample(MAIN), tmp_path)
    times = {"database": "2026-12-04T21:01:00Z", "left-out": "2026-12-04T21:02:00Z"}
    with prepared_runtime_check(inputs) as check:
        for unit in check.units:
            check.write(main_terms(unit, server_time=times[unit]))
    for unit, time in times.items():
        folder = tmp_path / "out" / "units" / unit
        record = record_of(tmp_path, unit)
        assert record["stages"]["runtime"]["reference_time"]["value"].startswith(time[:19])
        assert time[:19] in (folder / "runtime" / "stage.json").read_text(encoding="utf-8")
        for path in (each for each in folder.rglob("*") if each.is_file()):
            assert TOKEN_TIME[:19].encode() not in path.read_bytes(), path.name
        written_check.check_written_record(
            record, out_dir=tmp_path / "out", car_file=folder / "car.json", signing_keys_source=signing_keys_source()
        )


def test_a_unit_written_again_with_a_renewed_token_holds_the_new_time(tmp_path: Path) -> None:
    inputs = inputs_of(sample(MAIN), tmp_path)
    with prepared_runtime_check(inputs) as check:
        check.write(main_terms("database"))
        check.write(main_terms("database", server_time="2026-12-04T21:03:00Z"))
        assert check.units == ("left-out",)
        check.write(unit_terms(inputs, "left-out"))
    record = record_of(tmp_path, "database")
    assert record["stages"]["runtime"]["reference_time"]["value"].startswith("2026-12-04T21:03:00")
    car_file = tmp_path / "out" / "units" / "database" / "car.json"
    written_check.check_written_record(
        record, out_dir=tmp_path / "out", car_file=car_file, signing_keys_source=signing_keys_source()
    )
    with pytest.raises(ValueError, match="can be written"):
        check.write(main_terms("database"))


def test_a_unit_whose_summary_could_not_be_written_has_its_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(**given: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(tracked_module, "finish", fail)
    inputs = inputs_of(sample(MAIN), tmp_path)
    with pytest.raises(OSError, match="disk full"), prepared_runtime_check(inputs) as check:
        check.write(unit_terms(inputs, "database"))
    assert check.units == ("left-out",)


def test_leaving_the_check_with_a_unit_unwritten_is_a_defect_that_names_it(tmp_path: Path) -> None:
    inputs = inputs_of(sample(MAIN), tmp_path)
    with (
        pytest.raises(EvaluatorError, match=r"these units: left-out\. This is a defect"),
        prepared_runtime_check(inputs) as check,
    ):
        check.write(unit_terms(inputs, "database"))


def test_every_unit_is_checked_before_the_first_record_is_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    check_record = record_module.check_written_record
    seen: list[tuple[str, int]] = []

    def watch(document: dict[str, Any], **given: Any) -> None:
        seen.append((document["unit"], len(written_records(tmp_path))))
        check_record(document, **given)

    monkeypatch.setattr(record_module, "check_written_record", watch)
    inputs = inputs_of(sample(MAIN), tmp_path)
    with prepared_runtime_check(inputs) as check:
        assert seen == [("database", 0), ("left-out", 0)]
        assert written_records(tmp_path) == [] and not (tmp_path / "out" / "run.json").exists()
        assert check.units == ("database", "left-out")
        for unit in check.units:
            check.write(unit_terms(inputs, unit))


def test_a_units_token_of_another_run_is_refused(tmp_path: Path) -> None:
    other = dataclasses.replace(served_run(sample(MAIN)), issued_id="11111111-2222-4333-8444-" + "a" * 12)
    inputs = inputs_of(sample(MAIN), tmp_path)
    with (
        pytest.raises(IntegrityError, match="do not all belong to the same run"),
        prepared_runtime_check(inputs) as check,
    ):
        check.write(UnitTerms("database", RunTerms(other, False)))
    assert written_records(tmp_path) == []


def test_a_contract_refusal_while_writing_never_repeats_a_resource(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*given: object, **more: object) -> None:
        raise EvaluatorError(f"a value of {FAILS_ARN}")

    monkeypatch.setattr(tracked_module, "keep_runtime_record", refuse)
    with pytest.raises(EvaluatorError, match="does not meet the contract") as refused:
        run_check(inputs_of(sample(MAIN), tmp_path))
    assert "arn:" not in str(refused.value) and refused.value.__suppress_context__


def test_a_run_with_nothing_to_check_says_6_in_every_place(tmp_path: Path) -> None:
    given = sample(f"{MAIN}_empty_reading_no_selected_type")
    checked = run_check(inputs_of(given, tmp_path))
    assert checked.result.exit_code is ExitCode.COVERAGE_GAP
    assert run_file_of(tmp_path)["exit_codes"] == {"runtime": 6}
    for outcome in checked.written.values():
        summary = json.loads(outcome.summary_file.read_bytes())
        assert summary["run_exit_code"] == 6
        said = lines_said(tmp_path, summary)
        assert "The step passes" not in said and "the checks of the whole run did not pass" in said


def test_a_passing_unit_of_a_failing_run_is_not_said_to_pass(tmp_path: Path) -> None:
    """One unit fails a check and the other passes its own."""
    findings = sample_findings()
    findings[1]["resources"][0]["uid"] = LEFT_OUT_ARN
    findings[1]["status_code"] = "PASS"
    checked = run_check(inputs_with_report(tmp_path, findings))
    summary = checked.written["left-out"].summary
    assert checked.result.exit_code is not ExitCode.OK
    assert summary["run_exit_code"] == int(checked.result.exit_code)
    assert summary["run_reasons"]
    assert "The step passes" not in lines_said(tmp_path, summary)


def test_the_reason_of_a_run_that_fails_through_another_unit() -> None:
    passed = UnitResult("a", ExitCode.OK, True, False, True)
    failed = UnitResult("b", ExitCode.ASSERTION_FAILED, True, True, True)
    run = fold_unit_results(
        [passed, failed],
        reading_is_empty=False,
        reading_names_no_account=False,
        applied_documents_only=False,
        unresolved_by_reason={},
        unresolved_failed=0,
    )
    assert reasons_of(passed, run) == (ANOTHER_UNIT_REASON,)
    assert reasons_of(failed, run) == ()
    gap = UnitResult("c", ExitCode.COVERAGE_GAP, True, False, True)
    ranked = fold_unit_results(
        [failed, gap],
        reading_is_empty=False,
        reading_names_no_account=False,
        applied_documents_only=False,
        unresolved_by_reason={},
        unresolved_failed=0,
    )
    assert reasons_of(failed, ranked) == (ANOTHER_UNIT_REASON,)
    assert reasons_of(gap, ranked) == ()
