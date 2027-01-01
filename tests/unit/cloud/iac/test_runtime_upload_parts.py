"""The parts of the upload that need no server: the limit of each file, and when a run token counts as near its end."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from iltero_schemas.models.common.record_files import EvidenceRef
from iltero_schemas.models.common.sent_documents import RECORD_LIMITS

from iltero.cloud.iac import runtime_time_and_tokens
from iltero.cloud.iac.runtime_files import RecordFile, read_file
from iltero.cloud.iac.runtime_routes import FILE_BYTE_LIMITS, UPLOAD_RUNTIME_FILE, UPLOAD_RUNTIME_RECORD
from iltero.cloud.iac.runtime_time_and_tokens import (
    TOKEN_RENEWAL_MARGIN_SECONDS,
    Deadline,
    UnitTokens,
)
from iltero.cloud.transport_errors import DeadlinePassedError
from iltero.core.exceptions import InvalidInputError
from tests.unit.cloud.iac.runtime_server import JOB, LIFETIME_SECONDS, Clock, Rig, rig

_MIB = 1024 * 1024


def test_each_kind_of_file_has_the_contract_s_limit() -> None:
    assert dict(FILE_BYTE_LIMITS) == {
        "runtime_report": 12 * _MIB,
        "runtime_observations": 12 * _MIB,
        "runtime_unresolved": 16 * _MIB,
        "runtime_evaluations": 5 * _MIB,
        "runtime_resolutions": 5 * _MIB,
    }
    assert UPLOAD_RUNTIME_FILE.request_cap == 16 * _MIB
    assert UPLOAD_RUNTIME_RECORD.request_cap == RECORD_LIMITS.max_bytes


def test_a_file_over_the_limit_of_its_kind_is_not_read(tmp_path: Path) -> None:
    ref = EvidenceRef.model_construct(path="units/database/runtime/evaluations/001.json", size_bytes=5 * _MIB + 1)
    with pytest.raises(InvalidInputError, match="larger than the server accepts"):
        read_file(tmp_path, RecordFile("runtime_evaluations", ref))


def test_a_token_is_replaced_from_the_margin_before_its_end(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    given: Rig = rig(monkeypatch, tmp_path)
    run = given.run()
    tokens = UnitTokens(JOB, run, given.clock)
    given.clock.now += LIFETIME_SECONDS - TOKEN_RENEWAL_MARGIN_SECONDS - 1
    assert tokens.token("database") == run.first_unit_token
    given.clock.now += 1
    assert tokens.token("database").token != run.first_unit_token.token


def test_the_warnings_of_the_tokens_are_each_kept_once(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    given = rig(monkeypatch, tmp_path)
    run = given.run()
    warned = replace(run, first_unit_token=replace(run.first_unit_token, warning="check the job"))
    real = runtime_time_and_tokens.ask_for_unit_token
    warning = "check the job"
    monkeypatch.setattr(
        runtime_time_and_tokens, "ask_for_unit_token", lambda *args: replace(real(*args), warning=warning)
    )
    tokens = UnitTokens(JOB, warned, given.clock)
    tokens.token("left-out")
    assert tokens.warnings == ["check the job"]


def test_a_wait_past_the_deadline_is_refused_and_a_pause_is_cut_short() -> None:
    clock = Clock()
    deadline = Deadline(clock, clock.sleep)
    with pytest.raises(DeadlinePassedError):
        deadline.sleep(runtime_time_and_tokens.NO_NEW_ANSWER_DEADLINE_SECONDS + 1)
    deadline.pause(10_000)
    assert clock.waits == [runtime_time_and_tokens.NO_NEW_ANSWER_DEADLINE_SECONDS] and deadline.passed
