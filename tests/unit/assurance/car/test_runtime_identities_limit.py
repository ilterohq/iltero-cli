"""A runtime check's record is refused before anything is evaluated when the applied identities documents it reads name
more resources or characters than a runtime check is resolved against, whoever wrote the documents.

Every record here is read from the contract's installed vectors, and the contract's limits are made small to cross.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.iac import applied_identities
from iltero_schemas.models.iac.runtime_resolutions import read_kept_documents

from iltero import cli
from iltero.assurance.car import record_evaluations, verify
from iltero.assurance.car import rederive as rederive_module
from iltero.assurance.car import replay as replay_module
from iltero.assurance.car.kept_files import record_kept_files
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.record_package import record_package_name, write_record_package
from iltero.assurance.car.verify import check_record
from iltero.assurance.iac.runtime import kept_files as runtime_kept_files_module
from iltero.core.exceptions import IntegrityError, sanitize_error_message
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.car.runtime_vector_helpers import TRACKED, record_of, trusting_the_vector_keys

Run = Callable[..., tuple[int, str]]

# Each limit, the way the contract's reader reads it, and the words of the reader's message for it.
_LIMITS = {
    "MAX_APPLIED_IDENTITIES_RESOURCES": "brings the resources the applied identities documents name together past 1",
    "MAX_APPLIED_IDENTITIES_CHARACTERS": "past 1, the most a runtime check is resolved against",
}


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    def _run(*argv: str) -> tuple[int, str]:
        monkeypatch.setattr(sys, "argv", ["iltero", *argv])
        code = cli._run()
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    return _run


def _no_evaluation_file_is_read(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make reading an evaluation file fail the test, and reading the files of a record package, which hashes every
    one of them, as well. Only a record the CLI has not refused reaches either."""

    def refuse(*_: object, **__: object) -> None:
        raise AssertionError("the record was refused before any evaluation file is read")

    monkeypatch.setattr(runtime_kept_files_module.CitedRuntimeFiles, "__getitem__", refuse)
    monkeypatch.setattr(record_evaluations, "observe_listed_evaluations", refuse)
    monkeypatch.setattr(verify, "_manifest", refuse)
    monkeypatch.setattr(verify, "kept_findings", refuse)
    monkeypatch.setattr("iltero.assurance.car.verified.verification_report", refuse)


def _applied(record: Record) -> IacRuntimeCheck:
    change = record.car.change
    assert isinstance(change, IacRuntimeCheck)
    return change


def _kept_path(record: Record, number: int) -> Path:
    digest = _applied(record).applied_identities[number].digest
    return record.root / next(ref.path for ref in record.car.evidence_refs if ref.digest == digest)


def _one_byte_longer(record: Record, number: int) -> None:
    """Make document ``number`` not as long as the record's register says, so the reader leaves it out."""
    path = _kept_path(record, number)
    path.write_bytes(path.read_bytes() + b" ")


def _limit(monkeypatch: pytest.MonkeyPatch, name: str, value: int) -> None:
    monkeypatch.setattr(applied_identities, name, value)


def _refusal(record: Record) -> IntegrityError:
    with pytest.raises(IntegrityError) as refused:
        check_record(record, signing_keys_source())
    return refused.value


@pytest.mark.parametrize("limit", _LIMITS)
def test_verify_refuses_a_record_whose_applied_identities_pass_a_limit_with_exit_nine(
    limit: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    trusting_the_vector_keys(monkeypatch)
    record_of(TRACKED, tmp_path)
    _limit(monkeypatch, limit, 1)
    _no_evaluation_file_is_read(monkeypatch)
    code, output = run("record", "verify", str(tmp_path))
    assert code == ExitCode.INTEGRITY_FAILED
    assert _LIMITS[limit] in " ".join(output.split())
    assert "change.applied_identities.0" in output


@pytest.mark.parametrize("limit", _LIMITS)
def test_report_refuses_a_record_whose_applied_identities_pass_a_limit_with_exit_nine(
    limit: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    trusting_the_vector_keys(monkeypatch)
    record_of(TRACKED, tmp_path)
    _limit(monkeypatch, limit, 1)
    _no_evaluation_file_is_read(monkeypatch)
    code, output = run("record", "report", str(tmp_path))
    assert code == ExitCode.INTEGRITY_FAILED
    assert _LIMITS[limit] in " ".join(output.split())


@pytest.mark.parametrize("limit", _LIMITS)
def test_replay_refuses_a_record_whose_applied_identities_pass_a_limit_before_it_re_derives_anything(
    limit: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trusting_the_vector_keys(monkeypatch)
    record_of(TRACKED, tmp_path)
    _limit(monkeypatch, limit, 1)
    _no_evaluation_file_is_read(monkeypatch)

    def never(*_: object, **__: object) -> None:
        raise AssertionError("nothing is re-derived for a record that was refused")

    monkeypatch.setattr(replay_module, "rederive", never)
    monkeypatch.setattr(rederive_module, "rederive", never)
    with pytest.raises(IntegrityError) as refused:
        replay_module.replay(
            tmp_path,
            never,
            None,
            work_dir=tmp_path / "w",
            base=tmp_path,
            allow_different_evaluator=False,
            signing_keys_source=signing_keys_source(),
        )
    assert _LIMITS[limit] in " ".join(refused.value.message.split())


@pytest.mark.parametrize("limit", _LIMITS)
def test_a_record_package_is_refused_before_its_manifest_hashes_a_file(
    limit: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trusting_the_vector_keys(monkeypatch)
    record = record_of(TRACKED, tmp_path / "source")
    package = write_record_package(record.car, source_root=record.root, dest=tmp_path / record_package_name(record.car))
    packaged = load_record(package.directory)
    _limit(monkeypatch, limit, 1)
    _no_evaluation_file_is_read(monkeypatch)
    assert _LIMITS[limit] in " ".join(_refusal(packaged).message.split())


def test_a_record_whose_applied_identities_pass_no_limit_is_not_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trusting_the_vector_keys(monkeypatch)
    record_of(TRACKED, tmp_path)
    assert check_record(load_record(tmp_path), signing_keys_source()).problems == ()


def test_the_first_document_names_itself_when_it_alone_passes_a_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trusting_the_vector_keys(monkeypatch)
    record_of(TRACKED, tmp_path)
    _limit(monkeypatch, "MAX_APPLIED_IDENTITIES_RESOURCES", 1)
    assert "change.applied_identities.0 " in _refusal(load_record(tmp_path)).message


def test_the_second_document_is_named_when_the_first_passes_and_the_second_brings_the_total_past_the_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trusting_the_vector_keys(monkeypatch)
    record_of(TRACKED, tmp_path)
    # The first document names seven resources and the second one more.
    _limit(monkeypatch, "MAX_APPLIED_IDENTITIES_RESOURCES", 7)
    assert "change.applied_identities.1 " in _refusal(load_record(tmp_path)).message


def test_a_document_the_reader_leaves_out_is_not_counted_and_the_next_one_is_named_by_its_own_position(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trusting_the_vector_keys(monkeypatch)
    record = record_of(TRACKED, tmp_path)
    _one_byte_longer(record, 0)
    _limit(monkeypatch, "MAX_APPLIED_IDENTITIES_RESOURCES", 0)
    assert "change.applied_identities.1 " in _refusal(load_record(tmp_path)).message


def test_only_a_document_the_reader_leaves_out_would_pass_a_limit_so_nothing_is_refused_for_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trusting_the_vector_keys(monkeypatch)
    record = record_of(TRACKED, tmp_path)
    _one_byte_longer(record, 0)
    # The first document names seven resources, which is over this limit. The second names one.
    _limit(monkeypatch, "MAX_APPLIED_IDENTITIES_RESOURCES", 6)
    problems = check_record(load_record(tmp_path), signing_keys_source()).problems
    assert any("is not as long as the evidence register says" in problem.message for problem in problems)


@pytest.mark.parametrize(
    ("limit", "value"),
    [
        ("MAX_APPLIED_IDENTITIES_RESOURCES", 0),
        ("MAX_APPLIED_IDENTITIES_RESOURCES", 7),
        ("MAX_APPLIED_IDENTITIES_CHARACTERS", 0),
        ("MAX_APPLIED_IDENTITIES_CHARACTERS", 100),
        ("MAX_APPLIED_IDENTITIES_CHARACTERS", 304),
    ],
)
def test_the_position_and_message_are_the_ones_the_contract_s_reader_reports(
    limit: str, value: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trusting_the_vector_keys(monkeypatch)
    record_of(TRACKED, tmp_path)
    record = load_record(tmp_path)
    _limit(monkeypatch, limit, value)
    reported = read_kept_documents(record.car, _applied(record), record_kept_files(record)).document_problems
    assert len(reported) == 1
    where, message = reported[0]
    assert _refusal(record).message == (
        f"{sanitize_error_message(str(record.source))}: {where} {message}. "
        "The CLI read no evaluation file and resolved nothing against the documents."
    )
