"""Each evaluation file and each resolution file of a runtime check is read once by one command."""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

import pytest
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.iac.runtime_evaluation_files import EVALUATION_FILE_REF_ID_FOLDER
from iltero_schemas.models.iac.runtime_file_checks import RuntimeFileProblems
from iltero_schemas.models.iac.runtime_resolution_files import RESOLUTION_FILE_REF_ID_FOLDER
from iltero_schemas.vectors.vector_reports import vector_reader_signing_keys_file
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys

from iltero import cli
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.record_evaluations import observe_listed_evaluations
from iltero.assurance.car.replay_tally import ReplayTally
from iltero.assurance.car.verify import check_record
from iltero.assurance.iac.runtime import kept_files as kept_files_module
from iltero.core.exceptions import IntegrityError
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.unit.assurance.car.collected_events import runtime_files_read
from tests.unit.assurance.car.conftest import sample_record_folder

TRACKED = "iac/tracked_run_runtime_check"


@pytest.fixture(autouse=True)
def _vector_trust(monkeypatch: pytest.MonkeyPatch) -> None:
    trusted = vector_reader_signing_keys_file(run_statement_vector_keys())
    trust_keys(monkeypatch, trusted.keys)


def _reads(monkeypatch: pytest.MonkeyPatch) -> Counter[str]:
    """Count each read of an evaluation or resolution file, by the name the record gives it."""
    reads: Counter[str] = Counter()
    real = kept_files_module.numbered_file_bytes

    def counted(root: Path, name: str, limit: int) -> bytes:
        reads[name] += 1
        return real(root, name, limit)

    monkeypatch.setattr(kept_files_module, "numbered_file_bytes", counted)
    return reads


def _unit(tmp_path: Path) -> Path:
    return sample_record_folder(f"{TRACKED}.json", tmp_path / "folder").parent


def _runtime_files(record: Record) -> list[str]:
    folders = (EVALUATION_FILE_REF_ID_FOLDER, RESOLUTION_FILE_REF_ID_FOLDER)
    return [ref.path for ref in record.car.evidence_refs if ref.ref_id.startswith(folders)]


def _run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *argv: str) -> int:
    monkeypatch.setattr(sys, "argv", ["iltero", "record", *argv])
    code = cli._run()
    capsys.readouterr()
    return code


def test_checking_a_runtime_record_for_replay_reads_each_evaluation_and_resolution_file_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = load_record(_unit(tmp_path) / "car.json")
    reads = _reads(monkeypatch)
    tally = ReplayTally()
    checks = check_record(record, signing_keys_source(), observer=tally)
    assert checks.problems == ()
    assert tally.total > 0 and checks.resolutions is not None
    files = _runtime_files(record)
    assert {name: reads[name] for name in files} == dict.fromkeys(files, 1)


@requires_opa
def test_replay_reads_each_evaluation_and_resolution_file_of_a_runtime_check_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    unit = _unit(tmp_path)
    files = _runtime_files(load_record(unit / "car.json"))
    reads = _reads(monkeypatch)
    code = _run(monkeypatch, capsys, "replay", str(unit))
    # The sample replays partly (exit 6), which is as far as this test needs: it reached the comparison of scope.
    assert code not in (ExitCode.INTEGRITY_FAILED, ExitCode.INVALID_INPUT, ExitCode.EVALUATOR_ERROR)
    assert files
    assert {name: reads[name] for name in files} == dict.fromkeys(files, 1)


def test_the_report_of_a_runtime_check_reads_each_resolution_file_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    unit = _unit(tmp_path)
    record = load_record(unit / "car.json")
    resolution_files = [
        ref.path for ref in record.car.evidence_refs if ref.ref_id.startswith(RESOLUTION_FILE_REF_ID_FOLDER)
    ]
    assert resolution_files
    reads = _reads(monkeypatch)
    _run(monkeypatch, capsys, "report", str(unit))
    assert {name: reads[name] for name in resolution_files} == dict.fromkeys(resolution_files, 1)


class _Nothing:
    def see(self, index: int, event: AssuranceEvent) -> None:
        raise AssertionError("no evaluation is given when the files were not all read")


def test_a_runtime_check_whose_evaluation_files_were_not_all_read_is_not_replayed(tmp_path: Path) -> None:
    """The checks of the record list a file that is not given as a problem, and replay stops there. This is the guard
    for the one case left: the files were not all read and no problem was listed."""
    record = load_record(_unit(tmp_path) / "car.json")
    complete = runtime_files_read(record)
    assert complete.evaluations_read == "complete"
    partly = RuntimeFileProblems([], [], complete.resolutions_read, "some_not_given")
    with pytest.raises(IntegrityError, match="the evaluation files of the record could not all be read"):
        observe_listed_evaluations(record, partly, _Nothing())
    observe_listed_evaluations(record, complete, _Nothing())
