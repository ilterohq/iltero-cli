"""The events of a local runtime check: one not-evaluated result for each resource an assertion selects."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.change_types import IAC_RUNTIME_CHECK
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.event_order import event_order
from iltero_schemas.models.common.numbered_files import NumberedFilesLimitError, NumberedFilesWriterFaultError
from iltero_schemas.models.iac.runtime_check_rows import RuntimeCheckEvaluations
from iltero_schemas.models.iac.runtime_evaluation_files import MAX_CHECKS, MAX_EVALUATIONS
from iltero_schemas.models.iac.runtime_evaluation_writing import RecordFacts
from pydantic import ValidationError

from iltero.assurance.events.check import checked_event
from iltero.assurance.iac.run.kept_scans import Redaction
from iltero.assurance.iac.runtime.check import evaluation_files as files_module
from iltero.assurance.iac.runtime.check import events as events_module
from iltero.assurance.iac.runtime.check.coverage import local_runtime_coverage
from iltero.assurance.iac.runtime.check.evaluation_files import (
    _order_of,
    facts_of,
    measure_evaluation_files,
    write_evaluation_files,
    writer_of,
)
from iltero.assurance.iac.runtime.check.events import local_runtime_run
from iltero.assurance.iac.runtime.check.reading import KeptReading
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.rules import load_rules
from iltero.assurance.run.stage import StageFiles
from iltero.config.schema import RedactionConfig
from iltero.core.exceptions import EvaluatorError, InvalidInputError
from tests.conftest import STARTER_FILES
from tests.unit.assurance.iac.runtime.check.local_samples import (
    ACCOUNT,
    ALL_SAMPLES,
    EMPTY,
    FULL,
    NAMING_NO_SELECTED_CATEGORY,
    RAW_REPORT,
    compiled_for_the_plan_only,
    compiled_rds,
    compiled_with_another_type,
    provenance_for,
    reading_of,
    sample,
)


def _facts(reading: KeptReading) -> RecordFacts:
    provenance = provenance_for(reading)
    return facts_of(
        run_id=provenance.run_id,
        unit=provenance.unit,
        reading_digest=reading.report_digest,
        executor=provenance.executor,
        observed_at=provenance.observed_at,
        source_commit=provenance.source_commit,
        identities_digests=[],
    )


@pytest.mark.parametrize("name", ALL_SAMPLES)
def test_the_evaluation_files_are_byte_for_byte_the_contract_s(tmp_path: Path, name: str) -> None:
    record, texts = sample(name)
    reading = reading_of(tmp_path, name)
    run = local_runtime_run(compiled_rds(), reading, provenance_for(reading))
    writer = writer_of(run.events, _facts(reading))
    files = list(writer.files())
    assert [data.decode() for data in files] == [
        texts[f"units/database/runtime/evaluations/{number:03d}.json"] for number in range(1, len(files) + 1)
    ]
    assert writer.body.model_dump(mode="json") == record["change"]["evaluations"]
    assert run.subjects_per_assertion == record["stages"]["runtime"]["coverage"]["subjects_per_assertion"]


def test_every_event_is_not_evaluated_and_names_no_policy_engine(tmp_path: Path) -> None:
    reading = reading_of(tmp_path, FULL)
    events = local_runtime_run(compiled_rds(), reading, provenance_for(reading)).events
    assert len(events) == 3
    for event in events:
        assert (event["evaluation"]["status"], event["evaluation"]["status_reason"]) == (
            "not_evaluated",
            "subject_unresolved",
        )
        assert event["provenance"]["evaluator"] is None and event["provenance"]["bundle"] is None


def test_a_resource_is_known_by_its_cloud_identifier_alone(tmp_path: Path) -> None:
    reading = reading_of(tmp_path, FULL)
    events = local_runtime_run(compiled_rds(), reading, provenance_for(reading)).events
    assert sorted(event["subject"]["identities"][0]["value"] for event in events) == list(reading.resource_names)
    assert {(item["scheme"], item["scope"]) for event in events for item in event["subject"]["identities"]} == {
        ("aws_arn", None)
    }
    assert [event["subject"]["key"] for event in events] == sorted(event["subject"]["key"] for event in events)


def test_an_assertion_that_selects_none_of_the_named_resources_gets_one_event_without_a_subject(
    tmp_path: Path,
) -> None:
    reading = reading_of(tmp_path, NAMING_NO_SELECTED_CATEGORY)
    assert reading.resource_names
    events = local_runtime_run(compiled_rds(), reading, provenance_for(reading)).events
    assert [event["subject"] for event in events] == [{"kind": "resource", "key": None, "identities": []}]


def test_an_empty_reading_gives_each_assertion_one_event_without_a_subject(tmp_path: Path) -> None:
    reading = reading_of(tmp_path, EMPTY)
    events = local_runtime_run(compiled_rds(), reading, provenance_for(reading)).events
    assert [event["subject"]["key"] for event in events] == [None]


def test_a_runtime_event_s_checked_content_names_the_deployed_resources(tmp_path: Path) -> None:
    reading = reading_of(tmp_path, FULL)
    events = local_runtime_run(compiled_rds(), reading, provenance_for(reading)).events
    wanted = {
        "identities_digests": [],
        "kind": "deployed_resources",
        "reading_digest": "sha256:9c7b2b7613e0a3d35de92df5540317c360c16f8c53d4b2515bc42d7a2e6ecee4",
    }
    assert {json.dumps(event["provenance"]["checked_content"], sort_keys=True) for event in events} == {
        json.dumps(wanted, sort_keys=True)
    }


def test_a_hidden_account_leaves_no_resource_to_name_and_reaches_no_event(tmp_path: Path) -> None:
    hiding = Redaction(policy_from_config(None), (ACCOUNT,), TOOL_RUN_DIGESTS)
    reading = reading_of(tmp_path, FULL, redaction=hiding)
    assert ACCOUNT in json.dumps(RAW_REPORT) and reading.resource_names == ()
    run = local_runtime_run(compiled_rds(), reading, provenance_for(reading))
    assert [event["subject"]["key"] for event in run.events] == [None]
    assert ACCOUNT not in json.dumps(run.events)
    assert run.events[0]["provenance"]["checked_content"]["reading_digest"] == reading.report_digest


def test_an_assertion_the_runtime_check_does_not_evaluate_gets_no_event(tmp_path: Path) -> None:
    rules = load_rules(STARTER_FILES, [], activity=IAC_RUNTIME_CHECK, stage=Stage.RUNTIME, read=None).compiled
    left_out = {each.id for each in rules.excluded_assertions}
    assert left_out
    reading = reading_of(tmp_path, FULL)
    events = local_runtime_run(rules, reading, provenance_for(reading)).events
    assert left_out.isdisjoint({event["assertion"]["id"] for event in events})
    assert {event["assertion"]["id"] for event in events} == {each.id for each in rules.assertions}


def test_events_come_in_the_order_the_contract_fixes(tmp_path: Path) -> None:
    rules = load_rules(STARTER_FILES, [], activity=IAC_RUNTIME_CHECK, stage=Stage.RUNTIME, read=None).compiled
    reading = reading_of(tmp_path, FULL)
    events = local_runtime_run(rules, reading, provenance_for(reading)).events
    assert len(events) > 1
    assert events == sorted(events, key=lambda event: event_order(checked_event(event)))


def _reading_naming(tmp_path: Path, count: int) -> KeptReading:
    base = reading_of(tmp_path, FULL)
    assert base.contract_reading is not None
    arns = [
        ":".join(("arn", "aws", "rds", "us-east-1", ACCOUNT, "db", f"database-{number:06d}")) for number in range(count)
    ]
    contract_reading = base.contract_reading.model_copy(update={"resource_identifiers": arns})
    return dataclasses.replace(base, contract_reading=contract_reading)


# The limit counts every evaluation: one for each resource an assertion selects, and one without a subject for an
# assertion that selects none. So the second assertion adds exactly one to the resources the first one selects.
def test_a_run_with_as_many_evaluations_as_the_limit_allows_is_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(events_module, "MAX_EVALUATIONS", 4)
    reading = _reading_naming(tmp_path, 3)
    run = local_runtime_run(compiled_with_another_type(), reading, provenance_for(reading))
    assert len(run.events) == 4


def test_a_run_with_one_evaluation_more_than_the_limit_allows_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(events_module, "MAX_EVALUATIONS", 3)
    reading = _reading_naming(tmp_path, 3)
    with pytest.raises(InvalidInputError, match="at most 3"):
        local_runtime_run(compiled_with_another_type(), reading, provenance_for(reading))


def test_the_contract_s_limit_of_evaluations_is_the_one_the_run_refuses_at() -> None:
    assert events_module.MAX_EVALUATIONS == MAX_EVALUATIONS


class _FaultyWriter:
    """Stands for the contract's writer: it fails the way each test says, when it is made or when it gives its files."""

    def __init__(self, refusal: Exception, *, when: str) -> None:
        self.refusal = refusal
        self.when = when

    def __call__(self, evaluations: object, facts: object) -> _FaultyWriter:
        if self.when == "made":
            raise self.refusal
        return self

    def files(self) -> Iterator[bytes]:
        raise self.refusal
        yield b""


def _a_too_long_list_of_checks(executor: object) -> ValidationError:
    try:
        RuntimeCheckEvaluations.model_validate(
            {
                "executor": executor,
                "checks": [{}] * (MAX_CHECKS + 1),
                "count": 0,
                "files": [],
                "failed_or_undecided": [],
            }
        )
    except ValidationError as refused:
        return refused
    raise AssertionError("the contract accepted more checks than it allows")


@pytest.mark.parametrize("when", ["made", "files"])
def test_the_writer_refusals_map_to_exit_5_5_4_and_4(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, when: str
) -> None:
    reading = reading_of(tmp_path, FULL)
    events = local_runtime_run(compiled_rds(), reading, provenance_for(reading)).events
    refusals: list[tuple[Exception, type[Exception], str]] = [
        (NumberedFilesLimitError("too many files"), InvalidInputError, "too many files"),
        (
            _a_too_long_list_of_checks(events[0]["provenance"]["executor"]),
            InvalidInputError,
            "more assertions than a record may hold a row for",
        ),
        (NumberedFilesWriterFaultError("entries out of order"), EvaluatorError, "do not meet the contract"),
        (ValueError("the events differ from the record"), EvaluatorError, "do not meet the contract"),
    ]
    for refusal, kind, text in refusals:
        monkeypatch.setattr(files_module, "EvaluationFileWriter", _FaultyWriter(refusal, when=when))
        with pytest.raises(kind, match=text) as raised:
            measure_evaluation_files(writer_of(events, _facts(reading)))
        assert type(raised.value) is kind


def test_an_assertion_of_another_stage_is_refused_as_the_runner_refuses_it(tmp_path: Path) -> None:
    reading = reading_of(tmp_path, FULL)
    with pytest.raises(EvaluatorError, match="evaluated at plan, but this run evaluates the runtime stage"):
        local_runtime_run(compiled_for_the_plan_only(), reading, provenance_for(reading))


def test_a_hidden_resource_beside_visible_ones_leaves_one_event_less(tmp_path: Path) -> None:
    hiding = Redaction(policy_from_config(None), ("runtime-check-vector-fails",), TOOL_RUN_DIGESTS)
    reading = reading_of(tmp_path, FULL, redaction=hiding)
    assert reading.scan is not None and reading.scan.observations.redacted_results == 1
    run = local_runtime_run(compiled_rds(), reading, provenance_for(reading))
    assert len(run.events) == 2 and "runtime-check-vector-fails" not in json.dumps(run.events)
    coverage = local_runtime_coverage(IAC_RUNTIME_CHECK, reading.report_digest, compiled_rds(), run, "project_files")
    assert [(gap["kind"], gap["count"]) for gap in coverage["gaps"]] == [("subject_unresolved", 2)]


def test_an_account_hidden_by_a_policy_path_leaves_no_resource_to_name(tmp_path: Path) -> None:
    policy = policy_from_config(RedactionConfig(additional_paths=["cloud.account.uid"], exempt_paths=[]))
    reading = reading_of(tmp_path, FULL, redaction=Redaction(policy, (), TOOL_RUN_DIGESTS))
    assert (
        reading.resource_names == () and reading.scan is not None and reading.scan.observations.malformed_results == 3
    )
    run = local_runtime_run(compiled_rds(), reading, provenance_for(reading))
    assert [event["subject"]["key"] for event in run.events] == [None]
    assert ACCOUNT not in json.dumps(run.events)


def _run_of(tmp_path: Path) -> tuple[KeptReading, list[dict[str, Any]]]:
    reading = reading_of(tmp_path, FULL)
    return reading, local_runtime_run(compiled_rds(), reading, provenance_for(reading)).events


def test_the_order_the_cli_sorts_events_by_is_the_contract_s_order_key(tmp_path: Path) -> None:
    _, events = _run_of(tmp_path)
    for event in events:
        evaluation = checked_event(event)
        assert _order_of(event) == (evaluation.assertion.id, evaluation.subject.key if evaluation.subject else "")


def test_the_files_are_the_same_whatever_order_the_run_gave_its_events(tmp_path: Path) -> None:
    reading, events = _run_of(tmp_path)
    shuffled = list(reversed(events))
    assert list(writer_of(events, _facts(reading)).files()) == list(writer_of(shuffled, _facts(reading)).files())


def test_an_evaluation_given_twice_is_a_writer_fault_that_exits_four(tmp_path: Path) -> None:
    reading, events = _run_of(tmp_path)
    with pytest.raises(EvaluatorError, match="do not meet the contract"):
        measure_evaluation_files(writer_of([*events, events[0]], _facts(reading)))


def test_the_body_of_the_record_is_known_after_the_files_have_been_given(tmp_path: Path) -> None:
    reading, events = _run_of(tmp_path)
    writer = writer_of(events, _facts(reading))
    list(writer.files())
    assert writer.body.count == len(events)


def test_the_measuring_pass_stops_at_the_limit_without_asking_for_more_files(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asked: list[int] = []

    class Endless:
        def files(self) -> Iterator[bytes]:
            while True:
                asked.append(1)
                yield b"x" * 4

    monkeypatch.setattr(files_module, "MAX_KEPT_BYTES", 10)
    with pytest.raises(InvalidInputError, match="may cite at most 10 bytes"):
        measure_evaluation_files(Endless())  # type: ignore[arg-type]
    assert len(asked) == 3


class _Writer:
    """Stands for the contract's writer, giving the files it is told to in each pass."""

    def __init__(self, passes: list[list[bytes]]) -> None:
        self.passes = passes

    def files(self) -> Iterator[bytes]:
        yield from self.passes.pop(0)


@pytest.mark.parametrize(
    ("second", "text"),
    [
        ([b"one", b"CHANGED"], "file 2 differs from the one measured"),
        ([b"one", b"two", b"three"], "the writer gave one more file"),
        ([b"one"], "the writer gave fewer files"),
    ],
)
def test_a_second_pass_that_differs_is_a_writer_fault_found_before_the_file_is_written(
    tmp_path: Path, second: list[bytes], text: str
) -> None:
    files = StageFiles(OutLayout(tmp_path / "out", "root"), Stage.RUNTIME, "2026-12-15T00:00:00.000Z")
    writer = _Writer([[b"one", b"two"], second])
    measured = measure_evaluation_files(writer)  # type: ignore[arg-type]
    with pytest.raises(EvaluatorError, match=text):
        write_evaluation_files(files, writer, measured)  # type: ignore[arg-type]
    directory = files.layout.stage_dir(Stage.RUNTIME) / "evaluations"
    written = sorted(path.name for path in directory.iterdir()) if directory.exists() else []
    # A file that differs is never written. A file the writer gives too few of leaves those before it.
    assert "002.json" not in written or "differs" not in text
    assert "003.json" not in written


def test_the_evaluations_are_made_three_times_and_the_files_are_written_one_at_a_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The contract's writer builds the evaluations to check them, again to measure the files and again to write them.
    Each file is written before the next one is asked for, so no two files are held together."""
    built: list[int] = []
    real = files_module.evaluations_in_file_order

    def counting(events: list[dict[str, Any]]) -> Any:
        evaluations = real(events)

        def each() -> Iterator[Any]:
            built.append(1)
            yield from evaluations()

        return each

    monkeypatch.setattr(files_module, "evaluations_in_file_order", counting)
    reading, events = _run_of(tmp_path)
    writer = writer_of(events, _facts(reading))
    measured = measure_evaluation_files(writer)
    files = StageFiles(OutLayout(tmp_path / "out", "root"), Stage.RUNTIME, "2026-12-15T00:00:00.000Z")
    write_evaluation_files(files, writer, measured)
    assert len(built) == 3


def test_each_evaluation_file_is_written_before_the_next_one_is_asked_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log: list[str] = []

    class Spy:
        def files(self) -> Iterator[bytes]:
            for number in (1, 2, 3):
                log.append(f"asked {number}")
                yield f"file {number}".encode()

    real = files_module.atomic_write_private

    def writing(path: Path, data: bytes, **options: Any) -> None:
        log.append(f"written {path.name}")
        real(path, data, **options)

    monkeypatch.setattr(files_module, "atomic_write_private", writing)
    files = StageFiles(OutLayout(tmp_path / "out", "root"), Stage.RUNTIME, "2026-12-15T00:00:00.000Z")
    measured = measure_evaluation_files(Spy())  # type: ignore[arg-type]
    log.clear()
    write_evaluation_files(files, Spy(), measured)  # type: ignore[arg-type]
    assert log == ["asked 1", "written 001.json", "asked 2", "written 002.json", "asked 3", "written 003.json"]


# The rule "a listing over a limit opens no evaluation file" now lives in the contract: it checks a record's list of
# files against its limits before it asks the CLI for any file. The contract's own tests cover that refusal. The CLI's
# part is that its reader opens nothing until it is asked, which ``test_nothing_is_opened_until_a_file_is_asked_for`` in
# ``tests/unit/assurance/iac/runtime/test_evaluation_file_reader.py`` shows.
