"""A runtime check's record keeps its evaluations in files this CLI cannot send, so an upload of it is refused."""

from __future__ import annotations

from pathlib import Path

import pytest
from iltero_schemas.models.common.assertion import Stage

from iltero.cloud.credentials import RunToken
from iltero.cloud.submit import upload_stage
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.car.runtime_vector_helpers import TRACKED, record_of, trusting_the_vector_keys
from tests.unit.cloud.conftest import Server


def test_a_runtime_check_s_record_is_refused_with_exit_7_before_anything_is_sent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_token: RunToken
) -> None:
    trusting_the_vector_keys(monkeypatch)
    record = record_of(TRACKED, tmp_path)
    # A run's folder keeps each unit's record in the unit's own folder.
    (record.root / "units" / record.car.unit / "car.json").write_bytes((record.root / "car.json").read_bytes())
    server = Server({})
    report = upload_stage(
        server.transport(),
        run_token,
        out_dir=record.root,
        unit=record.car.unit,
        stage=Stage.RUNTIME,
        run_id=record.car.run.id,
        attempt=1,
        reply_digest=None,
    )
    assert report.exit_code is ExitCode.RECORD_NOT_SAVED
    assert report.error is not None and "keeps its evaluations in files beside its record" in report.error
    assert server.requests == []
