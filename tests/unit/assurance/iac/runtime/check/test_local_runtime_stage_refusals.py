"""How a runtime check refuses what it may not write, and the sizes a record may cite."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.common.numbered_files import NumberedFilesWriterFaultError
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.record_package import MAX_MEMBER_BYTES, MAX_TOTAL_BYTES
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.iac.runtime.check import evaluation_files as files_module
from iltero.assurance.iac.runtime.check import events as events_module
from iltero.assurance.iac.runtime.check import record as record_module
from iltero.assurance.iac.runtime.check.stage import RuntimeCheckInputs, assure_runtime_check
from iltero.core.exceptions import EvaluatorError, InvalidInputError, UsageError
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.iac.runtime.check.local_samples import (
    FULL,
    as_the_samples_were_run,
    stage_inputs,
)

_FILE_DIGESTS: dict[str, str] = json.loads(
    (Path(str(VECTORS)) / "runtime_evaluation_files" / "digests.json").read_text(encoding="utf-8")
)
_DIGESTS: dict[str, str] = json.loads((Path(str(VECTORS)) / "records" / "digests.json").read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def _the_time_and_the_contract_of_the_samples(monkeypatch: pytest.MonkeyPatch) -> None:
    as_the_samples_were_run(monkeypatch)


def _files(root: Path) -> set[str]:
    return {path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file()}


def _with(inputs: RuntimeCheckInputs, **changes: Any) -> RuntimeCheckInputs:
    return replace(inputs, **changes)


_SENTINEL = "sentinel.txt"


def _out_with_a_sentinel(tmp_path: Path) -> Path:
    """A Give a new folder with --out that holds one file of the user's own, which the CLI must never delete."""
    out = tmp_path / "out"
    out.mkdir()
    (out / _SENTINEL).write_text("the user's own file", encoding="utf-8")
    return out


# What the stage writes after it has measured its evaluation files, and the record that cites them.
_WRITTEN_AFTER_MEASURING = (
    "unresolved-resources.json",
    "redaction-policy.json",
    "car.json",
    "run.json",
    "unit.json",
    "stage.json",
)


def _left_by_a_refusal(out: Path) -> set[str]:
    """The files a refused check left under --out that the stage writes after measuring its evaluation files, or that
    are compiled rules or evaluation files. The files of the reading, which come first, are not among them."""
    return {
        name
        for name in _files(out) - {_SENTINEL}
        if name.endswith(_WRITTEN_AFTER_MEASURING) or "compiled" in name or "evaluations/" in name
    }


def test_too_many_evaluations_leave_no_record_and_the_folder_is_not_reused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = _out_with_a_sentinel(tmp_path)
    monkeypatch.setattr(events_module, "MAX_EVALUATIONS", 2)
    with pytest.raises(InvalidInputError, match="at most 2"):
        assure_runtime_check(stage_inputs(tmp_path, FULL))
    assert _left_by_a_refusal(out) == set()
    assert (out / _SENTINEL).read_text(encoding="utf-8") == "the user's own file"
    with pytest.raises(UsageError, match="Give a new folder with --out"):
        assure_runtime_check(stage_inputs(tmp_path, FULL))


def _cited_bytes(out: Path) -> int:
    car = json.loads((out / "units" / "database" / "car.json").read_bytes())
    return sum(ref["size_bytes"] for ref in car["evidence_refs"])


def test_files_over_the_size_a_record_may_cite_are_refused_before_any_evaluation_file_is_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = _out_with_a_sentinel(tmp_path)
    monkeypatch.setattr(files_module, "MAX_KEPT_BYTES", 10)
    with pytest.raises(InvalidInputError, match="may cite at most 10 bytes"):
        assure_runtime_check(stage_inputs(tmp_path, FULL))
    # The refusal comes from the measuring pass, before the stage writes any of its files.
    assert _left_by_a_refusal(out) == set()
    assert (out / _SENTINEL).read_text(encoding="utf-8") == "the user's own file"


def test_a_writer_refusal_of_the_measuring_pass_leaves_none_of_the_stage_s_files_and_keeps_the_user_s_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = _out_with_a_sentinel(tmp_path)

    def refuse(_events: object, _facts: object) -> None:
        raise NumberedFilesWriterFaultError("entries out of order")

    monkeypatch.setattr(files_module, "EvaluationFileWriter", refuse)
    with pytest.raises(EvaluatorError, match="do not meet the contract"):
        assure_runtime_check(stage_inputs(tmp_path, FULL))
    assert _left_by_a_refusal(out) == set()
    assert (out / _SENTINEL).read_text(encoding="utf-8") == "the user's own file"


def test_a_record_citing_files_of_exactly_the_most_bytes_is_written_and_verifies_and_one_byte_less_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = tmp_path / "first"
    first.mkdir()
    assure_runtime_check(stage_inputs(first, FULL))
    size = _cited_bytes(first / "out")
    monkeypatch.setattr(files_module, "MAX_KEPT_BYTES", size - 1)
    over = tmp_path / "over"
    over.mkdir()
    with pytest.raises(InvalidInputError, match="may cite at most"):
        assure_runtime_check(stage_inputs(over, FULL))
    monkeypatch.setattr(files_module, "MAX_KEPT_BYTES", size)
    exact = tmp_path / "exact"
    exact.mkdir()
    assure_runtime_check(stage_inputs(exact, FULL))
    assert (
        verify_record(
            load_record(exact / "out" / "units" / "database"),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ).problems
        == ()
    )


def test_the_most_a_record_may_cite_is_what_record_verify_reads_less_the_record_itself() -> None:
    assert files_module.MAX_KEPT_BYTES <= MAX_TOTAL_BYTES - MAX_MEMBER_BYTES


def test_a_record_over_the_size_record_verify_reads_is_refused_and_one_at_the_size_is_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = tmp_path / "first"
    first.mkdir()
    assure_runtime_check(stage_inputs(first, FULL))
    size = len((first / "out" / "units" / "database" / "car.json").read_bytes())
    monkeypatch.setattr(record_module, "MAX_MEMBER_BYTES", size - 1)
    over = tmp_path / "over"
    over.mkdir()
    with pytest.raises(InvalidInputError, match="reads at most"):
        assure_runtime_check(stage_inputs(over, FULL))
    assert not (over / "out" / "units" / "database" / "car.json").exists()
    assert not (over / "out" / "run.json").exists()
    monkeypatch.setattr(record_module, "MAX_MEMBER_BYTES", size)
    exact = tmp_path / "exact"
    exact.mkdir()
    assure_runtime_check(stage_inputs(exact, FULL))
    assert (exact / "out" / "units" / "database" / "car.json").is_file()
