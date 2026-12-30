"""The checks on the record an earlier stage wrote, made before a later stage of a tracked run spends the job's
identity token."""

from __future__ import annotations

from pathlib import Path
from typing import cast

import pytest
from iltero_schemas.models.common.car import CAR

from iltero.assurance.car.loaded_record import Record
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.prior import Prior
from iltero.cloud.session import check_server_record
from iltero.core.exceptions import IntegrityError
from tests.written_vectors import sample_record

_RECORD = sample_record("iac/tracked_run_deployed.json")


def _prior() -> Prior:
    return Prior(CAR.model_validate(_RECORD), _RECORD, "sha256:" + "0" * 64, cast(Record, None))


def test_a_record_of_the_unit_and_the_environment_asked_for_is_accepted() -> None:
    car = _prior().car
    check_server_record(_prior(), OutLayout(Path("out"), car.unit), car.subject.environment_name or "")


def test_a_record_of_another_unit_is_refused() -> None:
    """The server binds each run token to one unit, so a record of another unit never reaches its run."""
    car = _prior().car
    with pytest.raises(IntegrityError, match=f"The record is of unit {car.unit}, not network"):
        check_server_record(_prior(), OutLayout(Path("out"), "network"), car.subject.environment_name or "")
