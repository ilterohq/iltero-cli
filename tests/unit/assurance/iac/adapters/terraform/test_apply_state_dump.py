"""The state Terraform writes into its apply log when it cannot save it anywhere else.

The dump holds every value of every resource, secrets included, so nothing of it may be kept or shown. These messages
are written by hand in the shape Terraform gives them, because no captured log holds one.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from iltero.assurance.iac.adapters.terraform.apply import load_apply_log
from tests.unit.assurance.iac.adapters.conftest import APPLY, detail

SECRET = "a-generated-password"
DUMP = json.dumps(
    {
        "@level": "info",
        "@message": "Emergency state dump",
        "@module": "terraform.ui",
        "@timestamp": "2026-09-23T01:46:43.342446Z",
        "type": "log",
        "state": {"resources": [{"instances": [{"attributes": {"result": SECRET}}]}]},
    },
    separators=(",", ":"),
)
ERRORED = (APPLY / "errored.apply.ndjson").read_text(encoding="utf-8").splitlines()


@pytest.mark.parametrize(
    ("lines", "damaged"),
    [
        ([*ERRORED, DUMP], 0),
        ([*ERRORED[:-1], DUMP, ERRORED[-1]], 0),
        ([*ERRORED, DUMP[: DUMP.index(SECRET) + len(SECRET)]], 1),
    ],
    ids=["after the errors", "before the last error", "cut inside the state"],
)
def test_nothing_of_an_emergency_state_dump_is_kept(tmp_path: Path, lines: list[str], damaged: int) -> None:
    path = tmp_path / "apply.ndjson"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    reading = load_apply_log(path)
    assert SECRET not in repr(reading) and SECRET not in json.dumps(reading.as_dict())
    assert (detail(reading).errors_reported, detail(reading).damaged_lines) == (1, damaged)
