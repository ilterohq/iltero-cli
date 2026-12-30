"""The real evaluator's reading of a hand-written policy that reads outside its own package is refused."""

from __future__ import annotations

from pathlib import Path

import pytest

from iltero.assurance.evaluation.custom_policy import MANIFEST_FILE, load_custom_policy, package_reader
from iltero.assurance.evaluation.opa_binary import OpaBinary
from iltero.core.exceptions import InvalidInputError
from tests.smoke.conftest import requires_opa
from tests.unit.assurance.evaluation.test_custom_policy import MANIFEST, POLICY_ID

pytestmark = requires_opa
HEAD = f'package iltero.assertions["{POLICY_ID}"]\n'
OTHER = 'data.iltero.assertions["ACME.IAC.RESOURCE.AWS.S3.OTHER"].evaluate'


def _load(binary: OpaBinary, tmp_path: Path, policy: str) -> None:
    directory = tmp_path / "source"
    directory.mkdir()
    (directory / MANIFEST_FILE).write_text(MANIFEST, encoding="utf-8")
    (directory / "policy.rego").write_text(policy, encoding="utf-8")
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    load_custom_policy(directory, package_reader(binary, scratch))


@pytest.mark.parametrize(
    "body, reads",
    [
        (f"evaluate := {OTHER}\n", "data.iltero.assertions.ACME.IAC.RESOURCE.AWS.S3.OTHER.evaluate"),
        (f"import {OTHER[:-9]} as other\nevaluate := other.evaluate\n", "data.iltero.assertions."),
        ("evaluate := data[input.key]\n", r"data\[\.\.\.\]"),
        ("evaluate := data\n", "data\\.$"),
        ('evaluate if {\n    iltero := "other"\n    not data[iltero].assertions["A"].deny\n}\n', r"data\[\.\.\.\]"),
    ],
)
def test_a_policy_reading_outside_its_own_package_is_refused(
    binary: OpaBinary, tmp_path: Path, body: str, reads: str
) -> None:
    with pytest.raises(InvalidInputError, match=f"only its own rules and its input, but this one reads {reads}"):
        _load(binary, tmp_path, HEAD + body)


def test_a_policy_reading_within_its_own_package_is_accepted(binary: OpaBinary, tmp_path: Path) -> None:
    own = f'data.iltero.assertions["{POLICY_ID}"].helper'
    _load(binary, tmp_path, HEAD + f"helper := []\nevaluate := {own}\n")
