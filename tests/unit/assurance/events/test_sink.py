"""The events file: every event checked first, canonical bytes, private, its digest reported."""

from __future__ import annotations

import copy
import json
import stat
import sys
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import digest
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.events_file import events_file_bytes
from iltero_schemas.vectors import VECTORS

from iltero.assurance.events.sink import EVENTS_FILE, write_events
from iltero.core.exceptions import EvaluatorError

EVENT: dict[str, Any] = json.loads(
    (Path(str(VECTORS)) / "events" / "iac" / "plan_pass.json").read_text(encoding="utf-8")
)


def test_events_are_written_canonically_under_a_named_envelope_with_their_digest(tmp_path: Path) -> None:
    second = copy.deepcopy(EVENT)
    second["evaluation"]["status"] = "fail"
    written = write_events(tmp_path / "out", [EVENT, second])
    assert written.path == tmp_path / "out" / EVENTS_FILE and written.count == 2
    data = written.path.read_bytes()
    assert data == events_file_bytes([AssuranceEvent.model_validate(event) for event in (EVENT, second)])
    assert written.digest == digest(data)
    assert [e["evaluation"]["status"] for e in json.loads(data)["events"]] == ["pass", "fail"]


def test_an_event_outside_the_contract_is_refused_before_anything_is_written(tmp_path: Path) -> None:
    broken = copy.deepcopy(EVENT)
    broken["evaluation"]["status_reason"] = "evaluator_crash"
    broken["evaluation"]["policy_reason"] = "secret-value"
    with pytest.raises(EvaluatorError) as info:
        write_events(tmp_path / "out", [EVENT, broken])
    assert "evaluation: a status of pass has no status_reason" in str(info.value)
    assert "evaluator_crash" not in str(info.value)
    assert "secret-value" not in str(info.value)
    assert not (tmp_path / "out" / EVENTS_FILE).exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_the_file_is_private(tmp_path: Path) -> None:
    written = write_events(tmp_path / "out", [EVENT])
    assert stat.S_IMODE(written.path.stat().st_mode) == 0o600
