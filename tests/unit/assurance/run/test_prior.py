"""Reading the unit's record before a later stage adds to it."""

from __future__ import annotations

from pathlib import Path

import pytest
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_run_statements import PACKAGED_RECORD

from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.prior import read_prior
from iltero.core.exceptions import InvalidInputError
from tests.signing_keys_helper import signing_keys_source


def test_a_later_stage_refuses_a_record_taken_from_a_record_package(tmp_path: Path) -> None:
    layout = OutLayout(tmp_path, "root")
    layout.unit_dir.mkdir(parents=True)
    layout.car_file.write_bytes((Path(str(VECTORS)) / "records" / PACKAGED_RECORD).read_bytes())
    with pytest.raises(
        InvalidInputError, match="You cannot pack, upload, store or add to a record taken from a record package"
    ):
        read_prior(layout, Stage.POST_VERIFY, IAC_CHANGE, signing_keys_source())
