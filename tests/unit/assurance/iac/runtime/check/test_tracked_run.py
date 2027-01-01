"""What the runtime check of a run the server opened decides beyond what the contract's samples show, and what it
refuses before it writes any record."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import stat
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from iltero_schemas.models.common.numbered_files import NumberedFilesLimitError
from iltero_schemas.models.iac.applied_identities import AppliedIdentities
from iltero_schemas.models.providers.aws import AwsAccounts

from iltero.assurance.car import written_record_check as written_check
from iltero.assurance.car.written_record_check import RecordCheckError
from iltero.assurance.iac.runtime.check import evaluation_files as files_module
from iltero.assurance.iac.runtime.check import events as events_module
from iltero.assurance.iac.runtime.check import reading as reading_module
from iltero.assurance.iac.runtime.check import record as record_module
from iltero.assurance.iac.runtime.check import tracked_unit as unit_module
from iltero.assurance.iac.runtime.check.reading import HIDDEN_FILE_NAME
from iltero.assurance.iac.runtime.check.resolution import applied_document
from iltero.assurance.iac.runtime.check.run_result import (
    NOTHING_WAS_CHECKED,
    RunResult,
)
from iltero.assurance.iac.runtime.check.tracked import prepared_runtime_check
from iltero.assurance.iac.runtime.check.tracked_inputs import TrackedCheckInputs
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.origin import RunTerms
from iltero.assurance.run.result import NOTHING_TO_CHECK, result_lines
from iltero.config.schema import RedactionConfig
from iltero.core.exceptions import EvaluatorError, IlteroError, IntegrityError, InvalidInputError, UsageError
from iltero.core.exit_codes import ExitCode
from tests.plan_digests import served_digests
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.iac.runtime.check.tracked_samples import (
    ACCOUNT,
    FAILS_ARN,
    LEFT_OUT_ARN,
    MAIN,
    inputs_of,
    inputs_with_report,
    only_the_database_unit,
    record_of,
    report_at,
    run_check,
    sample,
    sample_findings,
    served_run,
    terms_of,
    unit_terms,
    written_records,
)

pytestmark = pytest.mark.usefixtures("as_the_tracked_samples")


def _status_counts(record: dict[str, Any]) -> dict[str, int]:
    return {name: count for name, count in record["stages"]["runtime"]["coverage"]["status_counts"].items() if count}


def test_a_run_whose_every_check_passes_exits_0(tmp_path: Path) -> None:
    findings = sample_findings()
    findings[0]["status_code"] = "PASS"
    result = run_check(only_the_database_unit(inputs_with_report(tmp_path, findings))).result
    assert result.exit_code is ExitCode.OK
    assert not result.check_failed
    assert [unit.note for unit in result.units] == [None]
    assert _status_counts(record_of(tmp_path, "database")) == {"pass": 2}


def test_a_scanner_result_that_is_no_decision_leaves_the_check_unknown(tmp_path: Path) -> None:
    findings = sample_findings()
    findings[0]["status_code"] = "MANUAL"
    result = run_check(only_the_database_unit(inputs_with_report(tmp_path, findings))).result
    assert result.exit_code is ExitCode.INDETERMINATE
    assert not result.check_failed
    assert _status_counts(record_of(tmp_path, "database")) == {"pass": 1, "unknown": 1}


def test_advisory_mode_does_not_soften_the_runtime_stage(tmp_path: Path) -> None:
    inputs = only_the_database_unit(inputs_with_report(tmp_path, sample_findings()))
    advisory = terms_of(sample(MAIN), advisory=True)
    checked = run_check(dataclasses.replace(inputs, terms=advisory))
    assert checked.result.exit_code is ExitCode.ASSERTION_FAILED
    assert checked.written["database"].summary["enforcement_mode"] == "enforcing"


def test_a_failed_check_stays_reported_when_a_coverage_gap_ranks_higher(tmp_path: Path) -> None:
    result = run_check(inputs_of(sample(MAIN), tmp_path)).result
    assert result.exit_code is ExitCode.COVERAGE_GAP
    assert result.check_failed
    assert {unit.unit: unit.check_failed for unit in result.units} == {"database": True, "left-out": False}


def test_a_unit_with_nothing_to_check_beside_a_checked_one_says_so_and_exits_0(tmp_path: Path) -> None:
    """The database unit has only a security group, which no check selects. The other unit has a database."""
    none_selected = sample(f"{MAIN}_empty_reading_no_selected_type")
    entries = {each["unit"]: each for each in none_selected.record["change"]["applied_identities"]}
    findings = sample_findings()[1:2]
    findings[0]["resources"][0]["uid"] = LEFT_OUT_ARN

    def change(inputs: TrackedCheckInputs) -> TrackedCheckInputs:
        database = inputs.applied_identities[0].model_copy(update={"digest": entries["database"]["digest"]})
        documents = dict(inputs.documents)
        documents[database.digest] = none_selected.file("applied-identities-database.json")
        return dataclasses.replace(
            inputs, applied_identities=(database, inputs.applied_identities[1]), documents=documents
        )

    checked = run_check(
        inputs_of(
            sample(MAIN),
            tmp_path,
            change=lambda inputs: change(dataclasses.replace(inputs, report=report_at(tmp_path, findings))),
        )
    )
    notes = {unit.unit: (unit.exit_code, unit.note) for unit in checked.result.units}
    assert notes == {"database": (ExitCode.OK, NOTHING_WAS_CHECKED), "left-out": (ExitCode.OK, None)}
    assert checked.result.exit_code is ExitCode.OK
    idle = json.loads(checked.written["database"].summary_file.read_bytes())
    assert (idle["outcome"], idle["note"]) == (NOTHING_TO_CHECK, NOTHING_WAS_CHECKED)
    lines = " ".join(str(line) for line in result_lines(idle, tmp_path / "car.json", symbols=False))
    assert "Nothing was checked" in lines and "The step passes" not in lines
    other = checked.written["left-out"].summary
    assert "note" not in other and "run_reasons" not in other
    assert idle["run_exit_code"] == other["run_exit_code"] == 0
    (verdict,) = [line for line in result_lines(idle, tmp_path / "car.json", symbols=False) if "Nothing" in line.text]
    assert verdict.style == "bold"
    # The run file keeps the contract's own outcome.
    assert NOTHING_TO_CHECK not in (tmp_path / "out" / "run.json").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("name", "empty", "no_account", "without"),
    [
        (f"{MAIN}_empty_reading", True, False, ()),
        (f"{MAIN}_no_applied_identities", False, False, ("database",)),
    ],
)
def test_an_incomplete_run_exits_6_and_says_why(
    tmp_path: Path, name: str, empty: bool, no_account: bool, without: tuple[str, ...]
) -> None:
    result = run_check(inputs_of(sample(name), tmp_path)).result
    assert result.exit_code is ExitCode.COVERAGE_GAP
    assert (result.reading_is_empty, result.reading_names_no_account) == (empty, no_account)
    assert result.units_without_applied_identities == without


def test_a_report_whose_mapped_checks_name_no_account_exits_6(tmp_path: Path) -> None:
    findings = sample_findings()[:1]
    findings[0]["metadata"]["event_code"] = "a_check_no_mapping_names"
    result = run_check(only_the_database_unit(inputs_with_report(tmp_path, findings))).result
    assert result.exit_code is ExitCode.COVERAGE_GAP
    assert result.reading_names_no_account and not result.reading_is_empty


@pytest.mark.parametrize(("known_from", "expected"), [("applied_documents_only", True), ("units_file", False)])
def test_how_the_server_knows_the_current_units_reaches_the_result(
    tmp_path: Path, known_from: str, expected: bool
) -> None:
    result = run_check(inputs_with_report(tmp_path, sample_findings(), current_units_known_from=known_from)).result
    assert result.applied_documents_only is expected


def test_each_unit_keeps_every_served_document_as_served_and_private(tmp_path: Path) -> None:
    inputs = inputs_of(sample(MAIN), tmp_path)
    run_check(inputs)
    for unit in ("database", "left-out"):
        for entry in inputs.applied_identities:
            kept = tmp_path / "out" / "units" / unit / "runtime" / f"applied-identities-{entry.unit}.json"
            assert kept.read_bytes() == inputs.documents[entry.digest]
            if sys.platform != "win32":
                assert stat.S_IMODE(kept.stat().st_mode) == 0o600


def _expecting(accounts: Sequence[str]) -> tuple[AwsAccounts, ...]:
    return (AwsAccounts(provider="aws", accounts=list(accounts)),) if accounts else ()


@pytest.mark.parametrize(("expected", "said"), [(["9999" + "8888" + "7777"], "does not expect"), ([], "is set")])
def test_an_account_the_server_does_not_expect_is_refused_before_any_record(
    tmp_path: Path, expected: list[str], said: str
) -> None:
    inputs = inputs_with_report(tmp_path, sample_findings(), expected_cloud_accounts=_expecting(expected))
    with pytest.raises(InvalidInputError, match=said) as refused:
        run_check(inputs)
    assert refused.value.code is ExitCode.INVALID_INPUT
    assert ACCOUNT not in str(refused.value) and "arn:" not in str(refused.value)
    assert written_records(tmp_path) == [] and not (tmp_path / "out" / "run.json").exists()


def test_a_wrong_commit_is_refused_before_anything_is_written(tmp_path: Path) -> None:
    inputs = inputs_of(sample(MAIN), tmp_path)
    other = inputs.source.model_copy(update={"commit": inputs.source.commit.model_copy(update={"sha": "a" * 40})})
    with pytest.raises(IlteroError, match="commit"):
        run_check(dataclasses.replace(inputs, source=other))
    assert not (tmp_path / "out").exists()


def test_a_record_over_the_size_limit_is_refused_before_any_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(record_module, "MAX_MEMBER_BYTES", 10)
    with pytest.raises(InvalidInputError, match="Ask whoever runs the server"):
        run_check(inputs_of(sample(MAIN), tmp_path))
    assert written_records(tmp_path) == []


def test_a_wrong_environment_is_refused_before_anything_is_written(tmp_path: Path) -> None:
    with pytest.raises(UsageError, match="opened this run for environment"):
        run_check(inputs_with_report(tmp_path, sample_findings(), environment="another-environment"))
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize(
    ("problem", "said"),
    [
        (RecordCheckError(f"names {FAILS_ARN}", problems=2), "found 2 problems,"),
        (RecordCheckError(f"names {FAILS_ARN}", problems=None), "could not be read back,"),
        (EvaluatorError(f"names {FAILS_ARN}"), "does not meet the contract,"),
    ],
)
def test_a_record_that_fails_its_own_check_leaves_no_record_of_any_unit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, problem: EvaluatorError, said: str
) -> None:
    check = record_module.check_written_record

    def fail_the_second(document: dict[str, Any], **given: Any) -> None:
        if document["unit"] == "left-out":
            raise problem
        check(document, **given)

    monkeypatch.setattr(record_module, "check_written_record", fail_the_second)
    with pytest.raises(EvaluatorError, match=said) as refused:
        run_check(inputs_of(sample(MAIN), tmp_path))
    assert str(refused.value).endswith("This is a defect of the CLI. Report it.")
    assert "arn:" not in str(refused.value) and refused.value.__suppress_context__
    assert written_records(tmp_path) == [] and not (tmp_path / "out" / "run.json").exists()


def test_the_record_check_says_how_many_problems_it_found(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("checked_record", "CAR", "Record", "canonical_bytes", "record_keys", "record_kept_files"):
        monkeypatch.setattr(written_check, name, MagicMock())
    monkeypatch.setattr(written_check, "kept_problems", lambda *given: [])
    monkeypatch.setattr(written_check, "with_key_words", lambda *given: ["first problem", "second problem"])
    with pytest.raises(RecordCheckError) as refused:
        written_check.check_written_record(
            {}, car_file=Path("car.json"), out_dir=Path("."), signing_keys_source=signing_keys_source()
        )
    assert refused.value.problems == 2


def test_a_folder_that_holds_a_run_is_refused(tmp_path: Path) -> None:
    inputs = inputs_of(sample(MAIN), tmp_path)
    run_check(inputs)
    with pytest.raises(UsageError, match="already holds a run"):
        run_check(inputs)


def test_too_many_evaluations_are_refused_with_what_the_user_of_a_run_can_do(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(events_module, "MAX_EVALUATIONS", 1)
    with pytest.raises(InvalidInputError, match="Ask whoever runs the server"):
        run_check(inputs_of(sample(MAIN), tmp_path))
    assert written_records(tmp_path) == []


def test_files_too_large_are_refused_with_what_the_user_of_a_run_can_do(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(files_module, "MAX_KEPT_BYTES", 10)
    with pytest.raises(InvalidInputError, match="Ask whoever runs the server") as refused:
        run_check(inputs_of(sample(MAIN), tmp_path))
    assert "Check fewer assertions" not in str(refused.value)
    assert written_records(tmp_path) == []


def test_too_many_resources_for_their_files_are_an_input_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*given: object) -> None:
        raise NumberedFilesLimitError("too many files")

    monkeypatch.setattr(unit_module, "write_resolutions", refuse)
    with pytest.raises(InvalidInputError, match="resources of unit database"):
        run_check(inputs_of(sample(MAIN), tmp_path))


def test_a_served_mapping_with_no_check_of_the_scanner_says_so(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def none(*given: object) -> None:
        raise ValueError("no check")

    monkeypatch.setattr(reading_module, "checks_to_run", none)
    with pytest.raises(InvalidInputError, match="the server served names no check of prowler"):
        run_check(inputs_of(sample(MAIN), tmp_path))


def test_a_document_of_another_unit_is_refused() -> None:
    inputs_entries = sample(MAIN).record["change"]["applied_identities"]
    entry = AppliedIdentities.model_validate(inputs_entries[0])
    data = sample(MAIN).file(f"applied-identities-{entry.unit}.json")
    renamed = entry.model_copy(update={"unit": "another"})
    with pytest.raises(IntegrityError, match="is a document of another unit"):
        applied_document(renamed, {entry.digest: data})


def test_unresolved_resources_are_counted_and_those_that_failed(tmp_path: Path) -> None:
    findings = sample_findings()
    findings[0]["resources"][0]["uid"] = ":".join(("arn", "aws", "rds", "us-east-1", ACCOUNT, "db", "in-no-document"))
    result = run_check(inputs_with_report(tmp_path, findings)).result
    assert result.unresolved_by_reason == {"possibly_managed_identity_unknown": 2}
    assert result.unresolved_failed == 1


def test_no_value_that_holds_resources_or_accounts_is_in_a_printed_form(tmp_path: Path) -> None:
    with prepared_runtime_check(inputs_of(sample(MAIN), tmp_path)) as check:
        shared = check._shared
        said = repr(shared) + repr(shared.inputs) + repr(shared.checked) + repr(shared.resolved)
        said += "".join(repr(each) for each in check._prepared.values())
        for unit in check.units:
            check.write(unit_terms(shared.inputs, unit))
    assert ACCOUNT not in said and "runtime-check-vector" not in said and "aws_db_instance." not in said


def test_redaction_and_the_runs_digest_rule_name_the_reading(tmp_path: Path) -> None:
    """The report holds values the project hides, so the record names a fixed file name and the keyed digest of the
    file the pipeline gave, and keeps the redacted bytes."""
    policy = policy_from_config(RedactionConfig(additional_paths=["cloud.account.uid"], exempt_paths=[]))
    digests = served_digests()
    served = dataclasses.replace(served_run(sample(MAIN)), digests=digests)
    inputs = only_the_database_unit(
        inputs_with_report(tmp_path, sample_findings(), policy=policy, terms=RunTerms(served, False))
    )
    run_check(inputs)
    assert inputs.report is not None
    given = "sha256:" + hashlib.sha256(inputs.report.read_bytes()).hexdigest()
    refs = record_of(tmp_path, "database")["evidence_refs"]
    (line,) = [each for each in refs if each["path"].rsplit("/", 1)[-1].startswith("sha256-")]
    assert line["source"] == {"name": HIDDEN_FILE_NAME, "digest": digests.given_file(given)}
    kept = (tmp_path / "out" / "units" / "database" / line["path"].removeprefix("units/database/")).read_bytes()
    assert line["digest"] == "sha256:" + hashlib.sha256(kept).hexdigest()
    assert ACCOUNT.encode() not in b"".join(
        json.dumps(finding["cloud"]["account"]).encode() for finding in json.loads(kept)
    )


def _without_a_unit(inputs: TrackedCheckInputs) -> TrackedCheckInputs:
    return dataclasses.replace(inputs, units=inputs.units[:1])


def _with_a_unit_twice(inputs: TrackedCheckInputs) -> TrackedCheckInputs:
    return dataclasses.replace(inputs, units=(*inputs.units, inputs.units[0]))


def _with_a_unit_both_ways(inputs: TrackedCheckInputs) -> TrackedCheckInputs:
    return dataclasses.replace(inputs, units_without_applied_identities=("database",))


def _with_another_document(inputs: TrackedCheckInputs) -> TrackedCheckInputs:
    return dataclasses.replace(inputs, documents={digest: b"{}" for digest in inputs.documents})


@pytest.mark.parametrize(
    ("disagree", "said"),
    [
        (_without_a_unit, "do not agree with the applied identities"),
        (_with_a_unit_twice, "more than once"),
        (_with_a_unit_both_ways, "do not agree with the applied identities"),
        (_with_another_document, "does not have the digest"),
    ],
)
def test_what_the_server_served_must_agree_with_itself(tmp_path: Path, disagree: Any, said: str) -> None:
    with pytest.raises(IntegrityError, match=said):
        run_check(inputs_of(sample(MAIN), tmp_path, change=disagree))
    assert written_records(tmp_path) == []


def test_nothing_is_printed_or_logged_with_a_resource_name_or_an_account(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    result: RunResult = run_check(inputs_of(sample(MAIN), tmp_path)).result
    printed = capsys.readouterr()
    said = printed.out + printed.err + caplog.text
    assert result.units
    assert ACCOUNT not in said and "runtime-check-vector" not in said and "aws_db_instance" not in said
