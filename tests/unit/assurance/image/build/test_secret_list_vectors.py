"""The contract's cases for a build's list of secret ids, read by the CLI's readers.

A list that holds anything but ids is refused with exit 5, in a Buildx metadata file and in a BuildKit attestation.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.image.build.attestation import read_attestation
from iltero.assurance.image.build.build_tools import BUILD_TOOLS
from iltero.core.exceptions import InvalidInputError
from iltero.core.exit_codes import ExitCode

_VECTORS = Path(str(VECTORS))
_BUILDX = BUILD_TOOLS["buildx"]
_ABOUT_THE_LIST = "list of the build's secrets"
_BUILDX_CASES: list[dict[str, Any]] = [
    case
    for case in json.loads((_VECTORS / "buildx" / "cases.json").read_text(encoding="utf-8"))["cases"]
    if _ABOUT_THE_LIST in case.get("message", "")
]
_ATTESTATION_CASES: list[dict[str, Any]] = [
    case
    for case in json.loads((_VECTORS / "attestations" / "cases.json").read_text(encoding="utf-8"))["cases"]
    if _ABOUT_THE_LIST in case.get("message", "") or case["name"] == "buildkit_secret_ids"
]


def test_the_cases_are_found() -> None:
    assert len(_BUILDX_CASES) == 2
    assert len(_ATTESTATION_CASES) == 3


_IMAGE_DIGEST = "sha256:" + "9" * 64


@pytest.mark.parametrize("case", _BUILDX_CASES, ids=[case["name"] for case in _BUILDX_CASES])
def test_a_buildx_metadata_file_whose_secret_list_holds_more_than_ids_is_refused_with_exit_5(
    case: dict[str, Any],
) -> None:
    path = _VECTORS / "buildx" / case["file"]
    with pytest.raises(InvalidInputError, match="list of the build's secrets") as refused:
        _BUILDX.read_metadata(path.read_bytes(), path)
    assert refused.value.code == ExitCode.INVALID_INPUT
    assert case["message"] in refused.value.message


@pytest.mark.parametrize("case", _ATTESTATION_CASES, ids=[case["name"] for case in _ATTESTATION_CASES])
def test_a_buildkit_attestation_is_read_or_refused_with_exit_5_as_the_contract_says(case: dict[str, Any]) -> None:
    path = _VECTORS / "attestations" / case["file"]
    if "message" not in case:
        assert read_attestation(path, case["subject_digests"][0]).statement is not None
        return
    with pytest.raises(InvalidInputError) as refused:
        read_attestation(path, _IMAGE_DIGEST)
    assert refused.value.code == ExitCode.INVALID_INPUT
    assert case["message"] in refused.value.message
